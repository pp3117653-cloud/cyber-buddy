# agent/runtime.py
from agent.ethics.governance import (
    RuntimeGovernance, DestructiveCommandTripwire,
    LoopAmplificationTripwire, ScopeTripwire)
from agent.ethics.hitl import ApprovalGate, AuditLedger, KillSwitch, Risk, guarded_execute
from agent.ethics.provenance import FlowController, fence, Trust

ledger  = AuditLedger("agent_audit.log")
kill    = KillSwitch("/tmp/agent_kill")
gate    = ApprovalGate(ledger, approver=my_ui_prompt_fn)
gov     = RuntimeGovernance(
    tripwires=[
        DestructiveCommandTripwire(),
        LoopAmplificationTripwire(max_same=5, window=30.0),
        ScopeTripwire({"tool_call": {"read_file", "search", "send_email"},
                       "memory_write": {"session", "longterm"}}),
    ],
    audit=ledger.append,
)
flow = FlowController(
    privileged_actions={"send_email", "delete_file", "execute_shell", "transfer_funds"})

RISK = {"read_file": Risk.LOW, "search": Risk.LOW,
        "send_email": Risk.HIGH, "delete_file": Risk.CRITICAL}

def run_tool(name: str, args: dict, taint, session_id: str = ""):
    ok, why = flow.check(name, taint)          # E3
    if not ok:
        raise PermissionError(why)
    return guarded_execute(                        # E1 + E2
        name, args, RISK.get(name, Risk.MED),
        governance=gov, gate=gate, kill=kill,
        runner=TOOL_IMPLS[name], session_id=session_id)

# Retrieval path: wrap and fence untrusted text before it hits the model
doc = flow.wrap_untrusted(raw_web_text, source="web:example.com")
prompt = system_prompt + fence(doc)