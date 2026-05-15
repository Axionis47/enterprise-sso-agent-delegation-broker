import json
from pathlib import Path
from uuid import NAMESPACE_URL, uuid5

from broker.domain import Identity


ROOT = Path(__file__).resolve().parent.parent
USER_CLIENT = "delegation-demo"
IDENTITY_AUDIENCE = "delegation-broker"


def subject_for(user_id: str) -> str:
    return str(uuid5(NAMESPACE_URL, f"local-delegation-demo:{user_id}"))


def demo_data() -> dict:
    return json.loads((ROOT / "fixtures" / "delegation.json").read_text())


def directory(data: dict) -> dict[str, Identity]:
    return {
        subject_for(user["id"]): Identity(
            subject_for(user["id"]), user["tenant"], "", frozenset(user["scopes"])
        )
        for user in data["users"]
    }


def audiences(data: dict) -> dict[str, frozenset[str]]:
    return {api["id"]: frozenset(api["scopes"]) for api in data["audiences"]}


def grants(data: dict) -> dict[tuple[str, str, str], frozenset[str]]:
    return {
        (agent["id"], grant["tenant"], grant["audience"]): frozenset(grant["scopes"])
        for agent in data["agents"]
        for grant in agent["grants"]
    }


def invoices() -> dict[tuple[str, str], dict]:
    return {
        ("meridian", "INV-101"): {
            "id": "INV-101",
            "tenant": "meridian",
            "supplier": "Evergreen Paper",
            "total_cents": 42750,
            "status": "pending_approval",
        },
        ("juniper", "INV-201"): {
            "id": "INV-201",
            "tenant": "juniper",
            "supplier": "Stonebridge Packaging",
            "total_cents": 18900,
            "status": "pending_approval",
        },
    }
