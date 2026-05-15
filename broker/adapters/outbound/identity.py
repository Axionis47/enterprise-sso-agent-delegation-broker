from dataclasses import dataclass
from typing import Callable

import jwt

from broker.application import InvalidIdentity
from broker.domain import Identity


LOGOUT_EVENT = "http://schemas.openid.net/event/backchannel-logout"


@dataclass(frozen=True)
class KeycloakIdentity:
    issuer: str
    user_client: str
    token_audience: str
    key_for_token: Callable[[str], object]
    directory: dict[str, Identity]
    agents: frozenset[str]

    def user(self, token: str) -> Identity:
        claims = self.access_claims(token)
        record = self.directory.get(claims["sub"])
        if claims["azp"] != self.user_client or record is None:
            raise InvalidIdentity("unregistered_user")
        session = claims.get("sid")
        if not isinstance(session, str) or not session:
            raise InvalidIdentity("missing_session")
        return Identity(record.user, record.tenant, session, record.scopes)

    def agent(self, token: str) -> str:
        claims = self.access_claims(token)
        if claims["azp"] not in self.agents:
            raise InvalidIdentity("unregistered_agent")
        return claims["azp"]

    def access_claims(self, token: str) -> dict:
        claims = self.decode(token, self.token_audience, ["exp", "iat", "sub", "azp"])
        if claims.get("typ") != "Bearer" or not isinstance(claims["azp"], str):
            raise InvalidIdentity("invalid_access_token")
        return claims

    def logout_session(self, token: str) -> str:
        claims = self.decode(
            token, self.user_client, ["exp", "iat", "jti", "sid", "events"]
        )
        events = claims["events"]
        if (
            not isinstance(events, dict)
            or events.get(LOGOUT_EVENT) != {}
            or "nonce" in claims
            or not isinstance(claims["sid"], str)
            or not claims["sid"]
        ):
            raise InvalidIdentity("invalid_logout_token")
        return claims["sid"]

    def decode(self, token: str, audience: str, required: list[str]) -> dict:
        try:
            return jwt.decode(
                token,
                self.key_for_token(token),
                issuer=self.issuer,
                audience=audience,
                algorithms=["RS256"],
                options={"require": ["iss", "aud", *required]},
            )
        except (jwt.PyJWTError, KeyError) as exc:
            raise InvalidIdentity("invalid_identity_token") from exc
