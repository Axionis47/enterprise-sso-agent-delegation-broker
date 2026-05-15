# Enterprise SSO & Agent Delegation Broker

An enterprise identity team uses this broker to let an agent act for a signed-in user without handing the agent the user's full account permissions. The broker authenticates both identities and issues a five-minute token limited to one tenant, one target API, and explicitly granted actions.

## Why it matters now

When an agent reads sensitive records or can approve a transaction, the customer's identity team needs to identify the actor, limit what it can do, and end its access when the user's session ends. Microsoft Entra documents distinct agent identities and user-delegated authorization. This demo makes those controls observable by checking that the same invoice token works before logout and is rejected after logout. [Microsoft Entra agent identities](https://learn.microsoft.com/en-us/entra/agent-id/agent-identities)

## Run it

Use Python 3.12 and a running Docker daemon with Compose.

```sh
make setup
make test
make up
make demo
make demo-saml
```

`make test` runs the broker's HTTP paths with real RSA signatures, a test clock, and an in-memory revocation adapter. It can run without Docker. `make up` starts PostgreSQL, Keycloak, and the broker, then configures the SAML identity provider. The first start downloads container images.

Sign in as **maya** for `make demo` and **jordan** for `make demo-saml`. Find the generated test password as `DEMO_PASSWORD` in `.state/dev.env`. The first walkthrough reads invoice `INV-101`, tries an ungranted approval, logs Maya out via Keycloak, and retries the same delegated read. The second walkthrough checks that Jordan can authorize an approval through SAML sign-in. Approval authorization is demonstrated without changing an invoice.

The first walkthrough has this expected output.

```text
Issued a delegation for invoices:read for 300 seconds.
{
  "id": "INV-101",
  "tenant": "meridian",
  "supplier": "Evergreen Paper",
  "total_cents": 42750,
  "status": "pending_approval"
}
Denied as expected: insufficient_scope
Ended the user's Keycloak session.
Denied as expected: revoked
```

Use `make down` to stop the containers. Compose retains the test database across restarts.

## Follow a request

1. [The demo driver](scripts/demo.py) opens a browser and exchanges the returned authorization code with Keycloak. It obtains a separate service-account credential for the agent.
2. [The HTTP adapter](broker/adapters/inbound/http.py) accepts the agent credential and user access token in `POST /delegations`. [The identity adapter](broker/adapters/outbound/identity.py) verifies each Keycloak token and uses the authenticated user subject to look up entitlements.
3. [The application](broker/application.py) calls `delegate` in [the domain](broker/domain.py). The domain requires the requested scope to be present in the user entitlements, agent grant, and target API policy.
4. [The JWT adapter](broker/adapters/outbound/tokens.py) signs the delegation. When the agent calls the invoice endpoint, the broker checks the signature, expiry, caller, tenant, audience, and requested action.
5. [The revocation adapter](broker/adapters/outbound/revocations.py) records the session from a verified back-channel logout. The protected endpoint checks that record before returning the invoice.

The bearer credential authenticates the agent on each protected request. The separate `X-Delegation` token identifies the user and the specific permissions delegated to that agent. That lets the API reject a token presented by a different authenticated agent.

## Engineering decisions

Require the user and the agent to authenticate separately. This lets the broker check the agent's grant and the user's permissions before it issues a token. Check revocation on each protected request. This adds a database read and lets logout end access before token expiry. The local Keycloak test checks both outcomes.

## Adjacent use cases

A warehouse assistant could read shipment records for an employee. Reuse token issuance and revocation. Add a shipping API audience and shipment permissions.

## Verification and deployment boundary

The [synthetic identity and permission fixture](fixtures/delegation.json) covers two tenants, two agents, and nine scenarios. All eleven HTTP tests passed, including an invalid logout audience and an agent credential mismatch. A local service test with Keycloak 26.8.2 and PostgreSQL 16 verified direct OIDC sign-in, brokered SAML sign-in, and early revocation after signed logout events. The Compose configuration passed validation. Container startup remains unverified on this machine.

The Compose configuration is designed for a single laptop and binds host services to loopback. An enterprise deployment requires trusted HTTPS endpoints, production key and secret storage, issuer and user provisioning tied to the actual identity provider, and a revocation retention policy. Operator grant withdrawal in this demo is protected by a generated local admin credential.

## Project record

The local implementation was first verified on November 25, 2026. The initial commit uses May 15, 2026 as a retrospective portfolio date.
