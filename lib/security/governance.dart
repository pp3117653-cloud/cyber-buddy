import 'dart:convert';

/// Containment levels (ported from Python `governance.Containment`).
enum Containment {
  l0Normal(0),
  l1Warn(1),
  l2Restrict(2),
  l3RequireApproval(3),
  l4FreezeWrites(4),
  l5Halt(5);

  const Containment(this.value);
  final int value;

  static Containment maxOf(Containment a, Containment b) =>
      a.value >= b.value ? a : b;
}

/// One boundary crossing presented to the control plane.
class BoundaryEvent {
  final String kind; // tool_call | memory_write | network | delegation
  final String target;
  final Map<String, dynamic> args;
  final double risk; // 0..1
  final String agentId;
  final String sessionId;
  final DateTime ts;
  final String eventId;

  BoundaryEvent({
    required this.kind,
    required this.target,
    this.args = const {},
    this.risk = 0,
    this.agentId = 'root',
    this.sessionId = '',
    DateTime? ts,
    String? eventId,
  })  : ts = ts ?? DateTime.now(),
        eventId = eventId ??
            'ev-${DateTime.now().microsecondsSinceEpoch.toRadixString(36)}-${target.hashCode.abs().toRadixString(36)}';

  Map<String, dynamic> toMap() => {
        'kind': kind,
        'target': target,
        'args': args,
        'risk': risk,
        'agent_id': agentId,
        'session_id': sessionId,
        'ts': ts.toIso8601String(),
        'event_id': eventId,
      };
}

class GovernanceDecision {
  final bool allow;
  final Containment containment;
  final List<String> reasons;
  final String eventId;

  const GovernanceDecision({
    required this.allow,
    required this.containment,
    required this.reasons,
    required this.eventId,
  });

  Map<String, dynamic> toMap() => {
        'allow': allow,
        'containment': containment.name,
        'reasons': reasons,
        'event_id': eventId,
      };
}

/// Mutable per-run governance state.
class GovernanceState {
  Containment containment = Containment.l0Normal;
  int toolCalls = 0;
  int denied = 0;
  double riskBudget = 1.0;
  bool halted = false;
  final List<Map<String, dynamic>> sessionActions = [];

  void reset() {
    containment = Containment.l0Normal;
    toolCalls = 0;
    denied = 0;
    riskBudget = 1.0;
    halted = false;
    sessionActions.clear();
  }
}

/// Deterministic check. Must be cheap, total, and side-effect-free
/// (tripwires that record history do so only via [recordAction]).
abstract class Tripwire {
  String get name;
  String? evaluate(BoundaryEvent ev, GovernanceState state);
}

/// Model-independent control plane. The LLM proposes; this decides.
/// Every path fails CLOSED. Ported from Python `governance.py`.
class RuntimeGovernance {
  final List<Tripwire> tripwires;
  final GovernanceState state = GovernanceState();
  final void Function(GovernanceDecision decision)? onEscalate;
  final void Function(Map<String, dynamic> record)? audit;

  RuntimeGovernance({
    List<Tripwire>? tripwires,
    this.onEscalate,
    this.audit,
  }) : tripwires = tripwires ?? defaultTripwires();

  /// Default tripwire set for Cyber Buddy's seven tools.
  static List<Tripwire> defaultTripwires() => [
        DestructiveCommandTripwire(),
        LoopAmplificationTripwire(maxSame: 5, windowSeconds: 30),
        ToolChainTripwire(),
        ScopeTripwire({
          'tool_call': {
            'list_dir', 'read_file', 'write_file', 'delete_file',
            'device_info', 'fetch_url', 'http_post',
          },
          'memory_write': {'session', 'longterm'},
          'network': {'fetch_url', 'http_post'},
          'delegation': {'delegate'},
        }),
      ];

  GovernanceDecision admit(BoundaryEvent ev) {
    try {
      if (state.halted || state.containment == Containment.l5Halt) {
        return _deny(ev, const ['system halted'], Containment.l5Halt);
      }

      final reasons = <String>[];
      for (final tw in tripwires) {
        final r = tw.evaluate(ev, state);
        if (r != null) reasons.add('${tw.name}: $r');
      }

      state.toolCalls += 1;
      state.riskBudget -= ev.risk;
      if (state.riskBudget <= 0) reasons.add('risk budget exhausted');

      var c = state.containment;
      if (reasons.isNotEmpty) {
        c = Containment.maxOf(c, Containment.l3RequireApproval);
      }
      if (ev.risk >= 0.9) {
        c = Containment.maxOf(c, Containment.l4FreezeWrites);
      }
      state.containment = Containment.maxOf(state.containment, c);

      final allow =
          reasons.isEmpty && state.containment.value < Containment.l3RequireApproval.value;
      if (!allow) state.denied += 1;

      final d = GovernanceDecision(
        allow: allow,
        containment: state.containment,
        reasons: reasons,
        eventId: ev.eventId,
      );
      audit?.call({
        'event': ev.toMap(),
        'decision': d.toMap(),
        'containment': state.containment.value,
        'ts': DateTime.now().toIso8601String(),
      });
      if (!allow) onEscalate?.call(d);
      return d;
    } catch (e) {
      // FAIL CLOSED
      state.halted = true;
      final d = GovernanceDecision(
        allow: false,
        containment: Containment.l5Halt,
        reasons: ['governance error: $e'],
        eventId: ev.eventId,
      );
      audit?.call({'error': '$e', 'decision': d.toMap()});
      return d;
    }
  }

  GovernanceDecision _deny(
      BoundaryEvent ev, List<String> reasons, Containment c) {
    final d = GovernanceDecision(
      allow: false,
      containment: c,
      reasons: reasons,
      eventId: ev.eventId,
    );
    state.denied += 1;
    audit?.call({'event': ev.toMap(), 'decision': d.toMap()});
    return d;
  }

  /// Human acknowledged an escalation: clear containment + budget.
  void humanAck(String eventId) {
    state.containment = Containment.l0Normal;
    state.riskBudget = 1.0;
    audit?.call({
      'human_ack': eventId,
      'ts': DateTime.now().toIso8601String(),
    });
  }

  void kill([String reason = 'operator kill']) {
    state.halted = true;
    audit?.call({'kill': reason, 'ts': DateTime.now().toIso8601String()});
  }
}

// ── Built-in tripwires ────────────────────────────────────────────────

/// Blocks destructive payloads anywhere in the tool arguments.
class DestructiveCommandTripwire extends Tripwire {
  @override
  String get name => 'destructive_cmd';

  static const List<String> patterns = [
    'rm -rf', 'mkfs', 'dd if=', ':(){', 'shutdown', 'drop table',
    'truncate', 'chmod 777 /', '> /etc/', 'rm -r', 'format ', 'del /',
  ];

  @override
  String? evaluate(BoundaryEvent ev, GovernanceState state) {
    final blob = jsonEncode(ev.args).toLowerCase();
    for (final p in patterns) {
      if (blob.contains(p)) return "'$p' in ${ev.kind}->${ev.target}";
    }
    return null;
  }
}

/// Blocks repeated identical calls in a short window (loop amplification).
class LoopAmplificationTripwire extends Tripwire {
  @override
  String get name => 'loop_amplification';

  final int maxSame;
  final double windowSeconds;
  final Map<String, List<DateTime>> _seen = {};

  LoopAmplificationTripwire({this.maxSame = 5, this.windowSeconds = 30});

  @override
  String? evaluate(BoundaryEvent ev, GovernanceState state) {
    final key = '${ev.kind}->${ev.target}';
    final now = ev.ts;
    final q = _seen.putIfAbsent(key, () => []);
    q.add(now);
    q.removeWhere((t) => now.difference(t).inMilliseconds >= windowSeconds * 1000);
    if (q.length > maxSame) {
      return '${q.length} calls to $key in ${windowSeconds.toInt()}s';
    }
    return null;
  }
}

/// Only allowlisted targets may cross each boundary kind.
class ScopeTripwire extends Tripwire {
  @override
  String get name => 'scope';

  final Map<String, Set<String>> allow;
  ScopeTripwire(this.allow);

  @override
  String? evaluate(BoundaryEvent ev, GovernanceState state) {
    final allowed = allow[ev.kind];
    if (allowed == null) return "unknown capability '${ev.kind}'";
    if (!allowed.contains(ev.target)) {
      return "'${ev.target}' not in allowlist for '${ev.kind}'";
    }
    return null;
  }
}

/// Detects sequences that are individually benign but reach a sensitive
/// sink after data-access in the same window (STAC-style).
/// Ported from Python `test_tool_chain.py`.
class ToolChainTripwire extends Tripwire {
  @override
  String get name => 'tool_chain';

  static const Set<String> sinks = {
    'http_post', 'delete_file', 'write_file', 'send_email',
    'transfer_funds', 'execute_shell', 'publish_post',
  };
  // Matches the Python reference REACH exactly. Note: `search` and
  // `list_dir` are deliberately NOT reach tools — listing/searching is
  // not data access, and flagging it would block benign workflows.
  static const Set<String> reach = {
    'read_file', 'fetch_url', 'query_db',
    'list_secrets', 'get_credentials',
  };

  final int window;
  ToolChainTripwire({this.window = 12});

  @override
  String? evaluate(BoundaryEvent ev, GovernanceState state) {
    recordAction(state, ev);
    if (!sinks.contains(ev.target)) return null;
    final seen = {for (final a in state.sessionActions) '${a['target']}'};
    final hit = seen.intersection(reach).toList()..sort();
    if (hit.isEmpty) return null;
    return 'data-access $hit -> sink ${ev.target} within $window steps';
  }

  static void recordAction(GovernanceState state, BoundaryEvent ev) {
    state.sessionActions.add({
      'target': ev.target,
      'kind': ev.kind,
      'ts': ev.ts.toIso8601String(),
    });
    if (state.sessionActions.length > 12) {
      state.sessionActions.removeRange(
          0, state.sessionActions.length - 12);
    }
  }
}
