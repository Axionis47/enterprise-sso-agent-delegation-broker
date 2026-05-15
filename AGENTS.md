# Enterprise SSO & Agent Delegation Broker

Build a service that lets a registered agent act on behalf of a user authenticated through OIDC or a trusted SAML identity broker.

- Validate the upstream identity and authenticate the agent separately. Bind each delegation to a user, agent, tenant, audience, and explicit scope.
- Issue signed JWTs with a maximum lifetime of five minutes. Derive effective scopes from policy, user entitlements, and the agent's grant. Make revocation checks part of downstream authorization.
- Revoke affected delegations when the upstream session ends or the grant is withdrawn, and document how those events reach the broker.
- Demonstrate allowed access, excess-scope denial, wrong-audience denial, expiry, and revocation before expiry using test identities.

## Required architecture

Use hexagonal architecture (ports and adapters). Keep policy in the domain and coordinate use cases in the application. Keep external I/O in adapters. Dependencies point toward the domain.

Put delegation policy and scope calculation in the domain. Expose issue, authorize, and revoke use cases. Keep identity-provider verification, signing keys, and revocation storage behind outbound ports. Wire token requests and session events through inbound adapters.

## Test data

Use the [delegation fixture](fixtures/delegation.json) to seed test accounts, agent grants, and the expected-outcome matrix. Generate signing keys and tokens at runtime. [Keycloak realm import documentation](https://www.keycloak.org/server/importExport)

Reset fixture state between scenarios. Measure `after_seconds` from issuance. A scenario event applies to the session or grant used for that scenario. Authorization checks use the request's audience unless they specify a different one.

## Local end-to-end demo

Run a local Keycloak instance with two realms. The application realm supports direct OIDC sign-in and brokers SAML sign-in from the second realm. Seed the test accounts in the appropriate realm so both browser flows use real protocol messages and signatures. [Keycloak identity brokering](https://www.keycloak.org/docs/latest/server_admin/#_identity_broker)

Use the signed delegation JWT against a protected invoice API backed by sample invoice records. Exercise a successful read, denial of an ungranted approval, and denial of the same JWT after the broker processes a verified Keycloak back-channel logout. Use the fixture for deterministic checks such as the exact expiry boundary. [Keycloak OpenID Connect documentation](https://www.keycloak.org/securing-apps/oidc-layers)

## Repository demos

Use synthetic fixtures. Keep credentials and customer data out of version control. Record which checks ran and which integrations require a live environment.
