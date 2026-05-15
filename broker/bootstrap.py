import os
from pathlib import Path

from cryptography.hazmat.primitives.serialization import load_pem_private_key
from jwt import PyJWKClient

from broker.adapters.inbound.http import create_app
from broker.adapters.outbound.identity import KeycloakIdentity
from broker.adapters.outbound.revocations import PostgresRevocations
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
)


def create_live_app():
    issuer = os.environ["OIDC_ISSUER"]
    jwks_url = os.environ.get(
        "OIDC_JWKS_URL", f"{issuer}/protocol/openid-connect/certs"
    )
    keys = PyJWKClient(jwks_url, timeout=5)
    data = demo_data()
    agent_ids = frozenset(agent["id"] for agent in data["agents"])
    identity = KeycloakIdentity(
        issuer,
        USER_CLIENT,
        IDENTITY_AUDIENCE,
        keys.get_signing_key_from_jwt,
        directory(data),
        agent_ids,
    )
    signing_key = load_pem_private_key(
        Path(os.environ["SIGNING_KEY_FILE"]).read_bytes(), password=None
    )
    tokens = SignedDelegationTokens(
        signing_key, signing_key.public_key(), os.environ["BROKER_ISSUER"]
    )
    revocations = PostgresRevocations(os.environ["REVOCATION_DSN"])
    revocations.create_table()
    broker = DelegationBroker(tokens, revocations, grants(data), audiences(data))
    return create_app(
        broker, identity, os.environ["GRANT_ADMIN_KEY"], LIFETIME_SECONDS, invoices()
    )
