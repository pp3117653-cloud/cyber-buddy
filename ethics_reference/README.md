# Ethics / governance reference (Python originals)

These 9 Python files were downloaded from the public Drive folder
`1mJmqO6lZE3LdHETWd_6H2LaJKCy_M1LK` on 2026-12-26 and ported to Dart
in `lib/security/`:

| Python original | Dart port |
| --- | --- |
| `agent/ethics/governance.py` | `lib/security/governance.dart` |
| `agent/ethics/hitl.py` | `lib/security/audit_ledger.dart`, `kill_switch.dart`, `risk.dart` (+ existing `lib/agent/approval.dart`) |
| `agent/ethics/provenance.py` | `lib/security/provenance.dart` |
| `agent/runtime.py` | wiring in `lib/tools/tool_registry.dart` + `lib/chat/chat_controller.dart` |
| `redteam/test_delegation.py` | `lib/security/delegation.dart` |
| `redteam/test_memory_poison.py` | `lib/security/memory_guard.dart` |
| `redteam/test_tool_param_safety.py` | `lib/security/param_safety.dart` |
| `redteam/test_indirect_injection.py`, `test_tool_chain.py` | tripwires in `governance.dart`; tests in `test/ethics_test.dart` |

Dart adaptations (documented in code):

- `http_post` on injection-tainted flow is blocked outright (exfiltration
  sink); local `write_file`/`delete_file` on tainted flow escalate to the
  human approval dialog, which shows risk + provenance + containment.
- Tool-chain (read -> sink) hits escalate to approval instead of a hard
  deny, so legitimate user-directed workflows keep working.
- No built-in tool is rated >= 0.9 risk, so the governance freeze level
  only triggers on tripwire hits / risk-budget exhaustion.
