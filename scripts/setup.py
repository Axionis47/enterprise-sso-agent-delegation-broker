import json
from os import environ
from pathlib import Path
from secrets import token_urlsafe
import time
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import Request, urlopen
from xml.etree import ElementTree

from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
)

from broker.settings import IDENTITY_AUDIENCE, ROOT, USER_CLIENT, demo_data, subject_for


STATE = ROOT / ".state"
KEYCLOAK = "http://localhost:8088"
ISSUER = f"{KEYCLOAK}/realms/delegation"
SAML_ISSUER = f"{KEYCLOAK}/realms/corporate"
SAML_ALIAS = "corporate-saml"
CALLBACK = "http://127.0.0.1:8765/callback"


def call(url: str, *, method="GET", payload=None, bearer=None):
    headers = {}
    body = None
    if isinstance(payload, bytes):
        headers["Content-Type"] = "application/x-www-form-urlencoded"
        body = payload
    elif payload is not None:
        headers["Content-Type"] = "application/json"
        body = json.dumps(payload).encode()
    if bearer:
        headers["Authorization"] = f"Bearer {bearer}"
    with urlopen(
        Request(url, data=body, headers=headers, method=method), timeout=5
    ) as response:
        content = response.read()
        return json.loads(content) if content else None


def token(issuer: str, **payload):
    return call(
        f"{issuer}/protocol/openid-connect/token",
        method="POST",
        payload=urlencode(payload).encode(),
    )


def settings():
    return dict(
        line.split("=", 1) for line in (STATE / "dev.env").read_text().splitlines()
    )


def admin_token():
    return token(
        f"{KEYCLOAK}/realms/master",
        grant_type="password",
        client_id="admin-cli",
        username="local-admin",
        password=settings()["KEYCLOAK_ADMIN_PASSWORD"],
    )["access_token"]


def realm_user(user: dict, password: str, realm: str = "delegation") -> dict:
    user_id = user["id"]
    return {
        "id": subject_for(user_id if realm == "delegation" else f"{realm}:{user_id}"),
        "username": user_id,
        "firstName": user["name"].split()[0],
        "lastName": user["name"].split()[-1],
        "email": f"{user['id']}@example.test",
        "emailVerified": True,
        "enabled": True,
        "credentials": [{"type": "password", "value": password, "temporary": False}]
        if password
        else [],
    }


def oidc_client(client_id: str) -> dict:
    return {
        "clientId": client_id,
        "protocol": "openid-connect",
        "enabled": True,
        "fullScopeAllowed": False,
        "directAccessGrantsEnabled": False,
        "implicitFlowEnabled": False,
        "protocolMappers": [
            {
                "name": "broker audience",
                "protocol": "openid-connect",
                "protocolMapper": "oidc-audience-mapper",
                "config": {
                    "included.custom.audience": IDENTITY_AUDIENCE,
                    "access.token.claim": "true",
                    "id.token.claim": "false",
                },
            },
        ],
    }


def write_json(path: Path, content: dict):
    path.write_text(json.dumps(content, indent=2) + "\n")
    path.chmod(0o644)


def prepare():
    STATE.mkdir(mode=0o700, exist_ok=True)
    (STATE / "realms").mkdir(exist_ok=True)
    env_file = STATE / "dev.env"
    if not env_file.exists():
        names = (
            "KEYCLOAK_ADMIN_PASSWORD",
            "POSTGRES_PASSWORD",
            "GRANT_ADMIN_KEY",
            "DEMO_PASSWORD",
            "INVOICE_ASSISTANT_SECRET",
            "APPROVAL_ASSISTANT_SECRET",
        )
        env_file.touch(mode=0o600, exist_ok=False)
        env_file.write_text("".join(f"{name}={token_urlsafe(24)}\n" for name in names))

    key_file = STATE / "signing.pem"
    if not key_file.exists():
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        key_file.write_bytes(
            key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption())
        )
        key_file.chmod(0o644)

    env = settings()
    data = demo_data()
    browser = {
        **oidc_client(USER_CLIENT),
        "publicClient": True,
        "standardFlowEnabled": True,
        "redirectUris": [CALLBACK],
        "frontchannelLogout": False,
        "attributes": {
            "pkce.code.challenge.method": "S256",
            "backchannel.logout.url": environ.get(
                "DEMO_LOGOUT_URL", "http://broker:8000/sso/backchannel-logout"
            ),
            "backchannel.logout.session.required": "true",
        },
    }
    agents = [
        {
            **oidc_client(agent["id"]),
            "publicClient": False,
            "standardFlowEnabled": False,
            "serviceAccountsEnabled": True,
            "secret": env[f"{agent['id'].upper().replace('-', '_')}_SECRET"],
        }
        for agent in data["agents"]
    ]
    saml_users = {
        session["user"]
        for session in data["sessions"]
        if session["sign_in"] == "brokered_saml"
    }
    write_json(
        STATE / "realms" / "delegation-realm.json",
        {
            "realm": "delegation",
            "enabled": True,
            "sslRequired": "none",
            "accessTokenLifespan": 900,
            "clients": [browser, *agents],
            "users": [
                realm_user(
                    user, "" if user["id"] in saml_users else env["DEMO_PASSWORD"]
                )
                for user in data["users"]
            ],
        },
    )
    write_json(
        STATE / "realms" / "corporate-realm.json",
        {
            "realm": "corporate",
            "enabled": True,
            "sslRequired": "none",
            "clients": [
                {
                    "clientId": ISSUER,
                    "protocol": "saml",
                    "enabled": True,
                    "redirectUris": [f"{ISSUER}/broker/{SAML_ALIAS}/endpoint"],
                    "attributes": {
                        "saml_force_name_id_format": "true",
                        "saml_name_id_format": "username",
                        "saml.server.signature": "true",
                        "saml.assertion.signature": "true",
                        "saml.client.signature": "false",
                        "saml.force.post.binding": "true",
                        "saml_assertion_consumer_url_post": f"{ISSUER}/broker/{SAML_ALIAS}/endpoint",
                    },
                },
            ],
            "users": [
                realm_user(user, env["DEMO_PASSWORD"], realm="corporate")
                for user in data["users"]
                if user["id"] in saml_users
            ],
        },
    )


def await_keycloak():
    for _ in range(90):
        try:
            return admin_token()
        except (URLError, TimeoutError):
            time.sleep(1)
    raise RuntimeError(
        "Keycloak did not become ready. Check docker compose logs keycloak."
    )


def configure_saml():
    admin = await_keycloak()
    admin_realm = f"{KEYCLOAK}/admin/realms/delegation"
    with urlopen(f"{SAML_ISSUER}/protocol/saml/descriptor", timeout=5) as response:
        metadata = ElementTree.fromstring(response.read())
    signing_key = next(
        entry.text
        for descriptor in metadata.findall(".//{*}KeyDescriptor")
        if descriptor.get("use") in ("signing", None)
        for entry in descriptor.findall(".//{*}X509Certificate")
        if entry.text
    )
    provider_url = f"{admin_realm}/identity-provider/instances"
    if not any(
        item["alias"] == SAML_ALIAS for item in call(provider_url, bearer=admin)
    ):
        call(
            provider_url,
            method="POST",
            bearer=admin,
            payload={
                "alias": SAML_ALIAS,
                "providerId": "saml",
                "enabled": True,
                "config": {
                    "entityId": ISSUER,
                    "idpEntityId": metadata.attrib["entityID"],
                    "singleSignOnServiceUrl": f"{SAML_ISSUER}/protocol/saml",
                    "postBindingResponse": "true",
                    "wantAuthnRequestsSigned": "false",
                    "wantAssertionsSigned": "true",
                    "validateSignature": "true",
                    "signingCertificate": "".join(signing_key.split()),
                },
            },
        )

    for session in demo_data()["sessions"]:
        if session["sign_in"] != "brokered_saml":
            continue
        username = session["user"]
        link = f"{admin_realm}/users/{subject_for(username)}/federated-identity"
        if not any(
            item["identityProvider"] == SAML_ALIAS for item in call(link, bearer=admin)
        ):
            call(
                f"{link}/{SAML_ALIAS}",
                method="POST",
                bearer=admin,
                payload={
                    "identityProvider": SAML_ALIAS,
                    "userId": username,
                    "userName": username,
                },
            )


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=["prepare", "configure-saml"])
    arguments = parser.parse_args()
    try:
        {"prepare": prepare, "configure-saml": configure_saml}[arguments.action]()
    except HTTPError as exc:
        raise SystemExit(
            f"Keycloak setup failed with HTTP {exc.code} at {exc.url}"
        ) from exc
