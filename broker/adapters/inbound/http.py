from secrets import compare_digest
from typing import Annotated

from fastapi import Depends, FastAPI, Form, Header, HTTPException, Response
from fastapi.responses import JSONResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, Field

from broker.application import DelegationBroker, IdentityProvider, InvalidIdentity
from broker.domain import Denied


class DelegationRequest(BaseModel):
    subject_token: str
    tenant: str = Field(min_length=1)
    audience: str = Field(min_length=1)
    scopes: list[str] = Field(min_length=1)


bearer = HTTPBearer()


def create_app(
    broker: DelegationBroker,
    identity: IdentityProvider,
    grant_admin_key: str,
    token_lifetime: int,
    invoices: dict[tuple[str, str], dict],
) -> FastAPI:
    app = FastAPI(title="Agent Delegation Broker")

    @app.exception_handler(Denied)
    async def deny(_, error: Denied):
        return JSONResponse({"detail": str(error)}, status_code=403)

    @app.exception_handler(InvalidIdentity)
    async def invalid_identity(_, error: InvalidIdentity):
        return JSONResponse(
            {"detail": str(error)},
            status_code=401,
            headers={"WWW-Authenticate": "Bearer"},
        )

    def agent_identity(
        authorization: Annotated[HTTPAuthorizationCredentials, Depends(bearer)],
    ) -> str:
        return identity.agent(authorization.credentials)

    @app.get("/health")
    def health():
        return {"status": "ready"}

    @app.post("/delegations")
    def issue(body: DelegationRequest, agent: Annotated[str, Depends(agent_identity)]):
        user = identity.user(body.subject_token)
        token = broker.issue(
            user, agent, body.tenant, body.audience, frozenset(body.scopes)
        )
        return JSONResponse(
            {
                "access_token": token,
                "token_type": "Bearer",
                "expires_in": token_lifetime,
            },
            headers={"Cache-Control": "no-store"},
        )

    @app.get("/tenants/{tenant}/invoices/{invoice_id}")
    def read_invoice(
        tenant: str,
        invoice_id: str,
        agent: Annotated[str, Depends(agent_identity)],
        x_delegation: Annotated[str, Header()],
    ):
        broker.authorize(x_delegation, agent, tenant, "billing-api", "invoices:read")
        invoice = invoices.get((tenant, invoice_id))
        if invoice is None:
            raise HTTPException(404, "invoice_not_found")
        return invoice

    @app.get("/tenants/{tenant}/invoices/{invoice_id}/approval-authorization")
    def check_approval(
        tenant: str,
        invoice_id: str,
        agent: Annotated[str, Depends(agent_identity)],
        x_delegation: Annotated[str, Header()],
    ):
        broker.authorize(x_delegation, agent, tenant, "billing-api", "invoices:approve")
        if (tenant, invoice_id) not in invoices:
            raise HTTPException(404, "invoice_not_found")
        return {"invoice_id": invoice_id, "can_approve": True}

    @app.get("/tenants/{tenant}/reports")
    def read_reports(
        tenant: str,
        agent: Annotated[str, Depends(agent_identity)],
        x_delegation: Annotated[str, Header()],
    ):
        broker.authorize(x_delegation, agent, tenant, "reports-api", "reports:read")
        return {"tenant": tenant, "reports": []}

    @app.post("/sso/backchannel-logout")
    def logout(logout_token: Annotated[str, Form()]):
        try:
            session = identity.logout_session(logout_token)
        except InvalidIdentity as exc:
            raise HTTPException(400, "invalid_logout_token") from exc
        broker.end_session(session)
        return Response(status_code=200)

    @app.delete("/grants/{agent}/{tenant}/{audience}", status_code=204)
    def withdraw_grant(
        agent: str,
        tenant: str,
        audience: str,
        authorization: Annotated[HTTPAuthorizationCredentials, Depends(bearer)],
    ):
        if not compare_digest(
            authorization.credentials.encode(), grant_admin_key.encode()
        ):
            raise HTTPException(403, "grant_admin_required")
        broker.withdraw_grant(agent, tenant, audience)
        return Response(status_code=204)

    return app
