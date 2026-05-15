from dataclasses import dataclass
from typing import Protocol

from broker.domain import Delegation, Denied, Identity, delegate, require_access


class InvalidIdentity(Exception):
    """The identity provider credential could not be authenticated."""


class IdentityProvider(Protocol):
    def user(self, token: str) -> Identity: ...

    def agent(self, token: str) -> str: ...

    def logout_session(self, token: str) -> str: ...


class DelegationTokens(Protocol):
    def sign(self, delegation: Delegation) -> str: ...

    def verify(self, token: str, audience: str) -> Delegation: ...


class Revocations(Protocol):
    def revoke_session(self, session: str) -> None: ...

    def revoke_grant(self, key: tuple[str, str, str]) -> None: ...

    def contains(self, session: str, grant: tuple[str, str, str]) -> bool: ...


@dataclass(frozen=True)
class DelegationBroker:
    tokens: DelegationTokens
    revocations: Revocations
    grants: dict[tuple[str, str, str], frozenset[str]]
    audiences: dict[str, frozenset[str]]

    def issue(
        self,
        user: Identity,
        agent: str,
        tenant: str,
        audience: str,
        scopes: frozenset[str],
    ) -> str:
        delegation = delegate(
            user,
            agent,
            tenant,
            audience,
            scopes,
            self.grants.get((agent, tenant, audience), frozenset()),
            self.audiences.get(audience, frozenset()),
        )
        self.require_active(delegation)
        return self.tokens.sign(delegation)

    def authorize(
        self, token: str, agent: str, tenant: str, audience: str, scope: str
    ) -> Delegation:
        delegation = self.tokens.verify(token, audience)
        require_access(delegation, agent, tenant, audience, scope)
        self.require_active(delegation)
        return delegation

    def end_session(self, session: str) -> None:
        self.revocations.revoke_session(session)

    def withdraw_grant(self, agent: str, tenant: str, audience: str) -> None:
        self.revocations.revoke_grant((agent, tenant, audience))

    def require_active(self, delegation: Delegation) -> None:
        if self.revocations.contains(delegation.session, delegation.grant_key):
            raise Denied("revoked")
