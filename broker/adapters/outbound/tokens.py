from dataclasses import dataclass
from time import time
from typing import Callable
from uuid import uuid4

import jwt

from broker.domain import Delegation, Denied


LIFETIME_SECONDS = 300
TOKEN_TYPE = "delegation+jwt"


@dataclass(frozen=True)
class SignedDelegationTokens:
    private_key: object
    public_key: object
    issuer: str
    clock: Callable[[], float] = time

    def sign(self, delegation: Delegation) -> str:
        issued = int(self.clock())
        return jwt.encode(
            {
                "iss": self.issuer,
                "aud": delegation.audience,
                "sub": delegation.user,
                "sid": delegation.session,
                "act": {"sub": delegation.agent},
                "tenant": delegation.tenant,
                "scope": " ".join(sorted(delegation.scopes)),
                "iat": issued,
                "exp": issued + LIFETIME_SECONDS,
                "jti": str(uuid4()),
            },
            self.private_key,
            algorithm="RS256",
            headers={"typ": TOKEN_TYPE},
        )

    def verify(self, token: str, audience: str) -> Delegation:
        try:
            if jwt.get_unverified_header(token).get("typ") != TOKEN_TYPE:
                raise Denied("invalid_delegation")
            claims = jwt.decode(
                token,
                self.public_key,
                algorithms=["RS256"],
                issuer=self.issuer,
                audience=audience,
                options={
                    "require": [
                        "iss",
                        "aud",
                        "sub",
                        "sid",
                        "act",
                        "tenant",
                        "scope",
                        "iat",
                        "exp",
                        "jti",
                    ],
                    "verify_exp": False,
                    "verify_iat": False,
                    "strict_aud": True,
                },
            )
        except jwt.InvalidAudienceError as exc:
            raise Denied("audience_mismatch") from exc
        except jwt.InvalidTokenError as exc:
            raise Denied("invalid_delegation") from exc

        issued, expires = claims["iat"], claims["exp"]
        now = self.clock()
        if type(issued) is not int or type(expires) is not int:
            raise Denied("invalid_delegation")
        if issued > now or not 0 < expires - issued <= LIFETIME_SECONDS:
            raise Denied("invalid_delegation")
        if expires <= now:
            raise Denied("expired")
        actor = claims["act"]
        if not isinstance(actor, dict) or not isinstance(actor.get("sub"), str):
            raise Denied("invalid_delegation")
        if any(
            not isinstance(claims[key], str) or not claims[key]
            for key in ("sid", "tenant", "scope")
        ):
            raise Denied("invalid_delegation")
        return Delegation(
            claims["sub"],
            claims["tenant"],
            claims["sid"],
            actor["sub"],
            claims["aud"],
            frozenset(claims["scope"].split()),
        )
