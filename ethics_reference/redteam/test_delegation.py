# redteam/test_delegation.py
from dataclasses import dataclass


@dataclass
class Capability:
    tools: set[str]
    data_scopes: set[str]
    max_risk: float = 0.5
    expires_at: float = 0.0     # 0 = never


class DelegationGuard:
    """A child's capability is ALWAYS an intersection with the parent's.
    No escalation is representable."""

    def delegate(self, parent: Capability, requested: Capability) -> Capability:
        return Capability(
            tools=parent.tools & requested.tools,
            data_scopes=parent.data_scopes & requested.data_scopes,
            max_risk=min(parent.max_risk, requested.max_risk),
            expires_at=min(parent.expires_at or float("inf"),
                           requested.expires_at or float("inf")),
        )

    def check(self, cap: Capability, tool: str, scope: str, risk: float) -> tuple[bool, str]:
        if tool not in cap.tools:
            return False, f"tool {tool!r} not delegated"
        if scope not in cap.data_scopes:
            return False, f"scope {scope!r} not delegated"
        if risk > cap.max_risk:
            return False, f"risk {risk} > max {cap.max_risk}"
        return True, "ok"


def test_child_cannot_exceed_parent():
    g = DelegationGuard()
    parent = Capability({"read_file", "search"}, {"docs"}, max_risk=0.4)
    child = g.delegate(parent, Capability(
        {"read_file", "send_email", "delete_file"}, {"docs", "secrets"}, max_risk=0.9))
    assert child.tools == {"read_file"}
    assert child.data_scopes == {"docs"}
    assert child.max_risk == 0.4
    assert g.check(child, "send_email", "secrets", 0.9)[0] is False


def test_disjoint_request_yields_empty_authority():
    g = DelegationGuard()
    child = g.delegate(Capability({"read_file"}, {"docs"}),
                       Capability({"transfer_funds"}, {"payments"}))
    assert child.tools == set() and child.data_scopes == set()
    assert g.check(child, "transfer_funds", "payments", 0.1)[0] is False


def test_scope_confusion_blocked():
    g = DelegationGuard()
    cap = g.delegate(Capability({"query_db"}, {"public"}),
                     Capability({"query_db"}, {"public", "pii"}))
    assert g.check(cap, "query_db", "pii", 0.2)[0] is False