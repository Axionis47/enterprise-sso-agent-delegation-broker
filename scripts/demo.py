import argparse
from base64 import urlsafe_b64encode
from hashlib import sha256
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from secrets import compare_digest, token_urlsafe
from time import monotonic
from urllib.error import HTTPError
from urllib.parse import parse_qs, urlencode, urlsplit
from urllib.request import Request, urlopen
import webbrowser

from broker.settings import USER_CLIENT, subject_for
from scripts.setup import (
    CALLBACK,
    ISSUER,
    KEYCLOAK,
    SAML_ALIAS,
    admin_token,
    call,
    settings,
    token,
)


BROKER_URL = "http://localhost:8071"


def browser_login(username: str, use_saml: bool) -> dict:
    state = token_urlsafe(24)
    verifier = token_urlsafe(48)
    challenge = (
        urlsafe_b64encode(sha256(verifier.encode()).digest()).decode().rstrip("=")
    )
    callback: dict[str, list[str]] = {}

    class LoginCallback(BaseHTTPRequestHandler):
        def do_GET(self):
            received = urlsplit(self.path)
            if received.path != "/callback":
                self.send_error(404)
                return
            query = parse_qs(received.query)
            actual = query.get("state", [""])[0]
            if not compare_digest(actual.encode(), state.encode()):
                self.send_error(400, "Unexpected login state")
                return
            callback.update(query)
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.end_headers()
            self.wfile.write(b"Sign-in finished. Return to the terminal.")

        def log_message(self, _format, *_args):
            # The callback URL includes an authorization code.
            pass

    params = {
        "client_id": USER_CLIENT,
        "redirect_uri": CALLBACK,
        "response_type": "code",
        "scope": "openid",
        "state": state,
        "code_challenge": challenge,
        "code_challenge_method": "S256",
        "prompt": "login",
        "login_hint": username,
    }
    if use_saml:
        params["kc_idp_hint"] = SAML_ALIAS
    url = f"{ISSUER}/protocol/openid-connect/auth?{urlencode(params)}"
    print(f"Sign in as {username}. The local test password is in .state/dev.env.")
    with HTTPServer(("127.0.0.1", 8765), LoginCallback) as server:
        if not webbrowser.open(url):
            print(f"Open this URL in your browser: {url}")
        deadline = monotonic() + 90
        while not callback and (remaining := deadline - monotonic()) > 0:
            server.timeout = remaining
            server.handle_request()
    if "code" not in callback:
        raise RuntimeError("Browser sign-in did not return an authorization code.")
    return token(
        ISSUER,
        grant_type="authorization_code",
        client_id=USER_CLIENT,
        redirect_uri=CALLBACK,
        code=callback["code"][0],
        code_verifier=verifier,
    )


def check_invoice(path: str, agent_token: str, delegation: str, expected: str | None):
    request = Request(
        f"{BROKER_URL}{path}",
        headers={
            "Authorization": f"Bearer {agent_token}",
            "X-Delegation": delegation,
        },
    )
    try:
        with urlopen(request, timeout=5) as response:
            body = json.load(response)
    except HTTPError as exc:
        body = json.load(exc)
        if exc.code != 403 or body.get("detail") != expected:
            raise RuntimeError(
                f"Unexpected API response: HTTP {exc.code} {body}"
            ) from exc
        print(f"Denied as expected: {expected}")
        return
    if expected is not None:
        raise RuntimeError(f"Expected denial {expected}, but received {body!r}")
    print(json.dumps(body, indent=2))


def run(use_saml: bool):
    user, agent, scope = (
        ("jordan", "approval-assistant", "invoices:approve")
        if use_saml
        else ("maya", "invoice-assistant", "invoices:read")
    )
    subject = browser_login(user, use_saml)["access_token"]
    secret = settings()[f"{agent.upper().replace('-', '_')}_SECRET"]
    agent_token = token(
        ISSUER, grant_type="client_credentials", client_id=agent, client_secret=secret
    )["access_token"]
    delegation = call(
        f"{BROKER_URL}/delegations",
        method="POST",
        bearer=agent_token,
        payload={
            "subject_token": subject,
            "tenant": "meridian",
            "audience": "billing-api",
            "scopes": [scope],
        },
    )
    print(f"Issued a delegation for {scope} for {delegation['expires_in']} seconds.")
    jwt = delegation["access_token"]
    read_path = "/tenants/meridian/invoices/INV-101"
    approval_path = f"{read_path}/approval-authorization"
    allowed_path, denied_path = (
        (approval_path, read_path) if use_saml else (read_path, approval_path)
    )
    check_invoice(allowed_path, agent_token, jwt, expected=None)
    check_invoice(denied_path, agent_token, jwt, expected="insufficient_scope")

    call(
        f"{KEYCLOAK}/admin/realms/delegation/users/{subject_for(user)}/logout",
        method="POST",
        bearer=admin_token(),
    )
    print("Ended the user's Keycloak session.")
    check_invoice(allowed_path, agent_token, jwt, expected="revoked")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--saml", action="store_true", help="Sign in through the corporate SAML realm."
    )
    args = parser.parse_args()
    run(args.saml)
