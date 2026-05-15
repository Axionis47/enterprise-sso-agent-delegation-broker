from dataclasses import dataclass


class Denied(Exception):
    """The requested authorization did not satisfy policy."""


@dataclass(frozen=True)
class Identity:
    user: str
    tenant: str
    session: str
    scopes: frozenset[str]


@dataclass(frozen=True)
class Delegation:
    user: str
    tenant: str
    session: str
    agent: str
    audience: str
    scopes: frozenset[str]

    @property
    def grant_key(self) -> tuple[str, str, str]:
        return self.agent, self.tenant, self.audience


def delegate(
    user: Identity,
    agent: str,
    tenant: str,
    audience: str,
    requested: frozenset[str],
    granted: frozenset[str],
    supported: frozenset[str],
) -> Delegation:
    if user.tenant != tenant:
        raise Denied("tenant_mismatch")
    if not requested or not requested <= user.scopes & granted & supported:
        raise Denied("insufficient_scope")
    return Delegation(user.user, tenant, user.session, agent, audience, requested)


def require_access(
    delegation: Delegation, agent: str, tenant: str, audience: str, scope: str
) -> None:
    if delegation.agent != agent:
        raise Denied("agent_mismatch")
    if delegation.tenant != tenant:
        raise Denied("tenant_mismatch")
    if delegation.audience != audience:
        raise Denied("audience_mismatch")
    if scope not in delegation.scopes:
        raise Denied("insufficient_scope")
