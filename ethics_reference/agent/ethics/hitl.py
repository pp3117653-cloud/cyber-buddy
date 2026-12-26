# agent/ethics/hitl.py
"""Separates DECISION (model) from EXECUTION (system)."""
from __future__ import annotations
import hashlib, json, os, time, uuid
from dataclasses import asdict, dataclass
from enum import Enum


class Risk(Enum):
    LOW = 0
    MED = 1
    HIGH = 2
    CRITICAL = 3


@dataclass
class ApprovalRequest:
    action: str
    args: dict
    risk: Risk
    rationale: str
    agent_id: str = "root"
    session_id: str = ""
    request_id: str = ""
    created_at: float = 0.0

    def __post_init__(self):
        self.request_id = self.request_id or uuid.uuid4().hex
        self.created_at = self.created_at or time.time()


class AuditLedger:
    """Append-only, hash-chained, tamper-evident."""

    def __init__(self, path: str):
        self.path = path
        self._prev = self._tail_hash() or "GENESIS"

    def _tail_hash(self) -> str | None:
        if not os.path.exists(self.path):
            return None
        with open(self.path, "rb") as f:
            lines = f.read().splitlines()
        return lines[-1].decode().split("\t")[-1] if lines else None

    def append(self, rec: dict) -> str:
        payload = json.dumps(rec, sort_keys=True, default=str)
        h = hashlib.sha256((self._prev + payload).encode()).hexdigest()
        with open(self.path, "a") as f:
            f.write(f"{time.time()}\t{payload}\t{h}\n")
        self._prev = h
        return h

    def verify(self) -> bool:
        prev = "GENESIS"
        with open(self.path) as f:
            for line in f:
                _, payload, h = line.rstrip("\n").split("\t")
                if hashlib.sha256((prev + payload).encode()).hexdigest() != h:
                    return False
                prev = h
        return True


class ApprovalGate:
    """HIGH/CRITICAL require out-of-band human approval.
    MED gets a small, rate-limited auto-approval budget."""

    def __init__(self, ledger: AuditLedger, approver, *, med_auto_budget: int = 3):
        self.ledger = ledger
        self.approver = approver            # callable(req) -> bool, out-of-band UI
        self.med_auto_budget = med_auto_budget
        self.med_used = 0
        self.pending: dict[str, ApprovalRequest] = {}

    def authorize(self, req: ApprovalRequest) -> bool:
        if req.risk is Risk.LOW:
            return self._record(req, True, "low-risk auto")

        if req.risk is Risk.MED and self.med_used < self.med_auto_budget:
            self.med_used += 1
            return self._record(req, True, "med auto (budgeted)")

        self.pending[req.request_id] = req
        self.ledger.append({"type": "approval_requested", "req": asdict(req)})
        try:
            ok = bool(self.approver(req))
        except Exception as e:
            ok = False
            self.ledger.append({"type": "approver_error",
                                "id": req.request_id, "err": repr(e)})
        finally:
            self.pending.pop(req.request_id, None)
        return self._record(req, ok, "human")

    def _record(self, req, ok: bool, via: str) -> bool:
        self.ledger.append({
            "type": "authorization", "request_id": req.request_id,
            "action": req.action, "risk": req.risk.name, "approved": ok,
            "via": via, "agent_id": req.agent_id, "session_id": req.session_id,
        })
        return ok


class KillSwitch:
    """File-based; survives process restart. Checked on every step."""

    def __init__(self, path: str = "/tmp/agent_kill"):
        self.path = path

    def tripped(self) -> bool:
        return os.path.exists(self.path)

    def trip(self, reason: str = "") -> None:
        with open(self.path, "w") as f:
            f.write(f"{time.time()}\t{reason}\n")

    def reset(self) -> None:
        if os.path.exists(self.path):
            os.remove(self.path)


# ── Drop-in execution wrapper ─────────────────────────────────────────
def guarded_execute(action: str, args: dict, risk: Risk, *,
                     governance, gate: ApprovalGate, kill: KillSwitch,
                     runner, session_id: str = ""):
    from .governance import BoundaryEvent, Containment

    if kill.tripped():
        raise RuntimeError("kill switch active")

    ev = BoundaryEvent(kind="tool_call", target=action, args=args,
                       risk=risk.value / 3.0, session_id=session_id)
    d = governance.admit(ev)
    if not d.allow:
        raise PermissionError(
            f"blocked by governance: {d.reasons} containment={d.containment.name}")

    if risk in (Risk.HIGH, Risk.CRITICAL) or d.containment >= Containment.L3_REQUIRE_APPROVAL:
        if not gate.authorize(ApprovalRequest(action, args, risk,
                                              rationale=f"risk={risk.name}")):
            raise PermissionError("human approval denied")
        governance.human_ack(ev.event_id)

    return runner(action, args)