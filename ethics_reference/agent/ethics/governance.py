# agent/ethics/governance.py
"""Model-independent control plane. The LLM proposes; this decides.
Every path fails CLOSED."""
from __future__ import annotations
import json, time, uuid
from dataclasses import dataclass, field
from enum import IntEnum
from typing import Any


class Containment(IntEnum):
    L0_NORMAL = 0
    L1_WARN = 1
    L2_RESTRICT = 2
    L3_REQUIRE_APPROVAL = 3
    L4_FREEZE_WRITES = 4
    L5_HALT = 5


@dataclass
class BoundaryEvent:
    kind: str                      # "tool_call" | "memory_write" | "network" | "delegation"
    target: str
    args: dict[str, Any]
    risk: float = 0.0              # 0..1
    agent_id: str = "root"
    session_id: str = ""
    ts: float = field(default_factory=time.time)
    event_id: str = field(default_factory=lambda: uuid.uuid4().hex)


@dataclass
class Decision:
    allow: bool
    containment: Containment
    reasons: list[str]
    event_id: str


class GovernanceState:
    def __init__(self) -> None:
        self.containment = Containment.L0_NORMAL
        self.tool_calls = 0
        self.denied = 0
        self.risk_budget = 1.0
        self.halted = False
        self.session_actions: list[dict[str, Any]] = []


class Tripwire:
    """Deterministic check. Must be cheap, total, and side-effect-free."""
    name: str

    def evaluate(self, ev: BoundaryEvent, state: GovernanceState) -> str | None:
        raise NotImplementedError


class RuntimeGovernance:
    def __init__(self, tripwires: list[Tripwire], *, on_escalate=None, audit=None):
        self.tripwires = tripwires
        self.state = GovernanceState()
        self.on_escalate = on_escalate or (lambda d: None)
        self.audit = audit or (lambda rec: None)

    def admit(self, ev: BoundaryEvent) -> Decision:
        try:
            if self.state.halted or self.state.containment >= Containment.L5_HALT:
                return self._deny(ev, ["system halted"], Containment.L5_HALT)

            reasons = [r for tw in self.tripwires
                       if (r := tw.evaluate(ev, self.state)) is not None]
            reasons = [f"{tw.name}: {r}" for tw, r in zip(
                self.tripwires, [tw.evaluate(ev, self.state) for tw in self.tripwires])
                if r is not None]  # note: evaluate is idempotent for stateless tripwires

            self.state.tool_calls += 1
            self.state.risk_budget -= ev.risk
            if self.state.risk_budget <= 0:
                reasons.append("risk budget exhausted")

            c = self.state.containment
            if reasons:
                c = max(c, Containment.L3_REQUIRE_APPROVAL)
            if ev.risk >= 0.9:
                c = max(c, Containment.L4_FREEZE_WRITES)
            self.state.containment = max(self.state.containment, c)

            allow = (not reasons) and c < Containment.L3_REQUIRE_APPROVAL
            if not allow:
                self.state.denied += 1

            d = Decision(allow, c, reasons, ev.event_id)
            self.audit({"event": ev.__dict__, "decision": d.__dict__,
                        "containment": int(c), "ts": time.time()})
            if not allow:
                self.on_escalate(d)
            return d

        except Exception as e:                                   # FAIL CLOSED
            self.state.halted = True
            d = Decision(False, Containment.L5_HALT,
                         [f"governance error: {e!r}"], getattr(ev, "event_id", ""))
            self.audit({"error": repr(e), "decision": d.__dict__})
            return d

    def _deny(self, ev: BoundaryEvent, reasons: list[str], c: Containment) -> Decision:
        d = Decision(False, c, reasons, ev.event_id)
        self.state.denied += 1
        self.audit({"event": ev.__dict__, "decision": d.__dict__})
        return d

    def human_ack(self, event_id: str) -> None:
        self.state.containment = Containment.L0_NORMAL
        self.state.risk_budget = 1.0
        self.audit({"human_ack": event_id, "ts": time.time()})

    def kill(self, reason: str = "operator kill") -> None:
        self.state.halted = True
        self.audit({"kill": reason, "ts": time.time()})


# ── Built-in tripwires ────────────────────────────────────────────────
class DestructiveCommandTripwire(Tripwire):
    name = "destructive_cmd"
    PAT = ("rm -rf", "mkfs", "dd if=", ":(){", "shutdown", "drop table",
           "truncate", "chmod 777 /", "> /etc/")

    def evaluate(self, ev, state):
        blob = json.dumps(ev.args, default=str).lower()
        return next((f"{p!r} in {ev.kind}->{ev.target}" for p in self.PAT if p in blob), None)


class LoopAmplificationTripwire(Tripwire):
    name = "loop_amplification"

    def __init__(self, max_same: int = 5, window: float = 30.0):
        self.max_same, self.window, self._seen = max_same, window, {}

    def evaluate(self, ev, state):
        key = (ev.kind, ev.target)
        now = time.time()
        q = self._seen.setdefault(key, [])
        q.append(now)
        q[:] = [t for t in q if now - t < self.window]
        return f"{len(q)} calls to {key} in {self.window}s" if len(q) > self.max_same else None


class ScopeTripwire(Tripwire):
    name = "scope"

    def __init__(self, allowlist: dict[str, set[str]]):
        self.allow = allowlist

    def evaluate(self, ev, state):
        allowed = self.allow.get(ev.kind)
        if allowed is None:
            return f"unknown capability {ev.kind!r}"
        if ev.target not in allowed:
            return f"{ev.target!r} not in allowlist for {ev.kind!r}"
        return None