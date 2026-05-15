from dataclasses import dataclass, field
from time import time

from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient
import jwt
import pytest

from broker.adapters.inbound.http import create_app
from broker.adapters.outbound.identity import KeycloakIdentity, LOGOUT_EVENT
from broker.adapters.outbound.tokens import LIFETIME_SECONDS, SignedDelegationTokens
from broker.application import DelegationBroker
from broker.settings import (
    IDENTITY_AUDIENCE,
    USER_CLIENT,
    audiences,
    demo_data,
    directory,
    grants,
    invoices,
    subject_for,
)


DATA = demo_data()
ISSUER = "https://idp.test/realms/delegation"
ADMIN_KEY = "fixture-admin-key"


@dataclass
class FixtureRevocations:
    sessions: set[str] = field(default_factory=set)
    grants: set[tuple[str, str, str]] = field(default_factory=set)

    def revoke_session(self, session):
        self.sessions.add(session)

    def revoke_grant(self, key):
        self.grants.add(key)

    def contains(self, session, grant):
        return session in self.sessions or grant in self.grants


@pytest.fixture(scope="module")
def keys():
    return tuple(
        rsa.generate_private_key(public_exponent=65537, key_size=2048) for _ in range(2)
    )


@pytest.fixture
def system(keys):
    identity_key, signing_key = keys
    elapsed = [0]
    started = int(time())
    tokens = SignedDelegationTokens(
        signing_key,
        signing_key.public_key(),
        "https://broker.test",
        lambda: started + elapsed[0],
    )
    broker = DelegationBroker(
        tokens, FixtureRevocations(), grants(DATA), audiences(DATA)
    )
    identity = KeycloakIdentity(
        ISSUER,
        USER_CLIENT,
        IDENTITY_AUDIENCE,
        lambda _: identity_key.public_key(),
        directory(DATA),
        frozenset(agent["id"] for agent in DATA["agents"]),
    )
    client = TestClient(
        create_app(broker, identity, ADMIN_KEY, LIFETIME_SECONDS, invoices())
    )
    return client, identity_key, elapsed


def identity_token(key, client: str, subject: str, **claims) -> str:
    return jwt.encode(
        {
            "iss": ISSUER,
            "aud": IDENTITY_AUDIENCE,
            "sub": subject,
            "azp": client,
            "typ": "Bearer",
            "iat": int(time()) - 1,
            "exp": int(time()) + 900,
            **claims,
        },
        key,
        algorithm="RS256",
    )


def issue(client, key, request):
    session = next(row for row in DATA["sessions"] if row["id"] == request["session"])
    user_token = identity_token(
        key, USER_CLIENT, subject_for(session["user"]), sid=session["id"]
    )
    agent_token = identity_token(key, request["agent"], f"service:{request['agent']}")
    headers = {"Authorization": f"Bearer {agent_token}"}
    response = client.post(
        "/delegations",
        headers=headers,
        json={
            "subject_token": user_token,
            "tenant": request["tenant"],
            "audience": request["audience"],
            "scopes": request["scopes"],
        },
    )
    return response, headers


def revoke(client, key, request, event):
    if event["type"] == "session_ended":
        logout_token = jwt.encode(
            {
                "iss": ISSUER,
                "aud": USER_CLIENT,
                "iat": int(time()) - 1,
                "exp": int(time()) + 60,
                "sid": request["session"],
                "jti": "fixture-logout",
                "events": {LOGOUT_EVENT: {}},
            },
            key,
            algorithm="RS256",
        )
        response = client.post(
            "/sso/backchannel-logout", data={"logout_token": logout_token}
        )
        assert response.status_code == 200
    else:
        path = "/grants/{agent}/{tenant}/{audience}".format_map(request)
        response = client.delete(path, headers={"Authorization": f"Bearer {ADMIN_KEY}"})
        assert response.status_code == 204


def resource_path(tenant, scope):
    invoice_id = {"meridian": "INV-101", "juniper": "INV-201"}[tenant]
    bill = f"/tenants/{tenant}/invoices/{invoice_id}"
    return {
        "invoices:read": bill,
        "invoices:approve": f"{bill}/approval-authorization",
        "reports:read": f"/tenants/{tenant}/reports",
    }[scope]


@pytest.mark.parametrize("scenario", DATA["scenarios"], ids=lambda case: case["name"])
def test_delegation_scenario(system, scenario):
    client, key, elapsed = system
    request = scenario["request"]
    response, headers = issue(client, key, request)
    expected = scenario["expected_issuance"]
    if expected != "issued":
        assert response.status_code == 403
        assert response.json() == {"detail": expected}
        return

    assert response.status_code == 200
    assert response.json()["expires_in"] == DATA["token_lifetime_seconds"]
    headers["X-Delegation"] = response.json()["access_token"]
    event = scenario.get("event")
    for check in scenario["authorization_checks"]:
        elapsed[0] = check["after_seconds"]
        if event and elapsed[0] >= event["after_seconds"]:
            revoke(client, key, request, event)
            event = None
        path = resource_path(request["tenant"], check["required_scope"])
        response = client.get(path, headers=headers)
        if check["expected"] == "allowed":
            assert response.status_code == 200
        else:
            assert response.status_code == 403
            assert response.json() == {"detail": check["expected"]}

    if "event" in scenario:
        response, _ = issue(client, key, request)
        assert response.status_code == 403
        assert response.json() == {"detail": "revoked"}


def test_logout_with_wrong_audience_cannot_revoke(system):
    client, key, _ = system
    request = DATA["scenarios"][0]["request"]
    result, headers = issue(client, key, request)
    headers["X-Delegation"] = result.json()["access_token"]
    token = identity_token(
        key,
        USER_CLIENT,
        subject_for("maya"),
        sid="maya-oidc",
        jti="misaddressed-logout",
        events={LOGOUT_EVENT: {}},
    )
    assert (
        client.post("/sso/backchannel-logout", data={"logout_token": token}).status_code
        == 400
    )
    assert (
        client.get("/tenants/meridian/invoices/INV-101", headers=headers).status_code
        == 200
    )


def test_delegation_requires_the_original_authenticated_agent(system):
    client, key, _ = system
    request = DATA["scenarios"][0]["request"]
    result, _ = issue(client, key, request)
    other_agent = identity_token(
        key, "approval-assistant", "service:approval-assistant"
    )
    response = client.get(
        "/tenants/meridian/invoices/INV-101",
        headers={
            "Authorization": f"Bearer {other_agent}",
            "X-Delegation": result.json()["access_token"],
        },
    )
    assert response.status_code == 403
    assert response.json() == {"detail": "agent_mismatch"}
