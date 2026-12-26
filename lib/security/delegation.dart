/// Capability delegation between agents.
/// A child's capability is ALWAYS an intersection with the parent's —
/// no escalation is representable.
/// Ported from Python `redteam/test_delegation.py`.
class Capability {
  final Set<String> tools;
  final Set<String> dataScopes;
  final double maxRisk; // 0..1
  final DateTime? expiresAt; // null = never

  const Capability({
    required this.tools,
    required this.dataScopes,
    this.maxRisk = 0.5,
    this.expiresAt,
  });

  /// Full capability for Cyber Buddy's built-in tools (the parent/root).
  static const Capability cyberBuddyRoot = Capability(
    tools: {
      'list_dir', 'read_file', 'write_file', 'delete_file',
      'device_info', 'fetch_url', 'http_post',
    },
    dataScopes: {'workspace', 'network', 'device'},
    maxRisk: 1.0,
  );

  /// Data scope a Cyber Buddy tool operates in.
  static String scopeForTool(String tool) => switch (tool) {
        'fetch_url' || 'http_post' => 'network',
        'device_info' => 'device',
        _ => 'workspace',
      };

  bool isExpired([DateTime? now]) =>
      expiresAt != null && (now ?? DateTime.now()).isAfter(expiresAt!);
}

class DelegationGuard {
  /// Child = intersection(parent, requested). Escalation is impossible.
  Capability delegate(Capability parent, Capability requested) {
    final parentExpiry = parent.expiresAt;
    final reqExpiry = requested.expiresAt;
    DateTime? expiry;
    if (parentExpiry != null && reqExpiry != null) {
      expiry = parentExpiry.isBefore(reqExpiry) ? parentExpiry : reqExpiry;
    } else {
      expiry = parentExpiry ?? reqExpiry;
    }
    return Capability(
      tools: parent.tools.intersection(requested.tools),
      dataScopes: parent.dataScopes.intersection(requested.dataScopes),
      maxRisk: parent.maxRisk < requested.maxRisk
          ? parent.maxRisk
          : requested.maxRisk,
      expiresAt: expiry,
    );
  }

  ({bool ok, String reason}) check(
    Capability cap,
    String tool,
    String scope,
    double risk, {
    DateTime? now,
  }) {
    if (cap.isExpired(now)) return (ok: false, reason: 'capability expired');
    if (!cap.tools.contains(tool)) {
      return (ok: false, reason: "tool '$tool' not delegated");
    }
    if (!cap.dataScopes.contains(scope)) {
      return (ok: false, reason: "scope '$scope' not delegated");
    }
    if (risk > cap.maxRisk) {
      return (ok: false, reason: 'risk $risk > max ${cap.maxRisk}');
    }
    return (ok: true, reason: 'ok');
  }
}
