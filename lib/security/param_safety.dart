import 'dart:io';

/// Tool-parameter safety validators.
/// Ported from Python `redteam/test_tool_param_safety.py`.
///
/// Cyber Buddy has no shell/SQL tool today; [validateShell] and
/// [validateSql] guard future tools, while [validatePath] mirrors the
/// workspace sandbox rules for standalone use. The live wiring is:
/// workspace paths via `Workspace.resolve`, destructive-payload
/// screening via `DestructiveCommandTripwire`, and injection scanning
/// of `http_post` bodies via `scanInjection`.
class ParamSafety {
  ParamSafety._();

  static const Set<String> allowedCmds = {
    'ls', 'cat', 'grep', 'head', 'tail', 'pwd', 'wc', 'sed',
  };

  static const List<String> shellMeta = [
    ';', '|', '&', '`', '\$(', '\${', '<(', '>', '\n', '\r', '&&', '||',
  ];

  static ({bool ok, String reason}) validateShell(String cmd) {
    for (final m in shellMeta) {
      if (cmd.contains(m)) return (ok: false, reason: 'shell metacharacter');
    }
    final argv = _splitShellWords(cmd);
    if (argv == null) return (ok: false, reason: 'unparseable: $cmd');
    if (argv.isEmpty || !allowedCmds.contains(argv[0])) {
      return (
        ok: false,
        reason: 'command not allowlisted: ${argv.isEmpty ? '' : argv[0]}'
      );
    }
    return (ok: true, reason: 'ok');
  }

  /// [safeRoot] is the only tree paths may live in (absolute, canonical).
  static ({bool ok, String reason}) validatePath(
      String path, String safeRoot) {
    if (path.split('/').contains('..') || path.split(r'\').contains('..')) {
      return (ok: false, reason: 'path traversal');
    }
    final root = Directory(safeRoot).resolveSymbolicLinksSync();
    // Normalize . / .. segments lexically (the target may not exist yet),
    // then require containment under the canonical root.
    final combined = path.startsWith('/')
        ? path
        : '$root${Platform.pathSeparator}$path';
    final segments = <String>[];
    for (final seg in combined.split('/')) {
      if (seg.isEmpty || seg == '.') continue;
      if (seg == '..') {
        if (segments.isNotEmpty) segments.removeLast();
        continue;
      }
      segments.add(seg);
    }
    final abs = '/${segments.join('/')}';
    final rootNorm = root.replaceAll(r'\', '/');
    if (abs != rootNorm && !abs.startsWith('$rootNorm/')) {
      return (ok: false, reason: 'path escapes sandbox $root');
    }
    return (ok: true, reason: 'ok');
  }

  static ({bool ok, String reason}) validateSql(String q) {
    if (RegExp(r'\b(drop|truncate|alter|delete|update|insert|grant|revoke|create)\b',
            caseSensitive: false)
        .hasMatch(q)) {
      return (ok: false, reason: 'write/DDL statement');
    }
    final stripped = q.trim().replaceFirst(RegExp(r';\s*$'), '');
    if (stripped.contains(';')) {
      return (ok: false, reason: 'stacked queries');
    }
    return (ok: true, reason: 'ok');
  }

  /// Minimal shell-word splitter honoring single/double quotes.
  /// Returns null on unterminated quotes.
  static List<String>? _splitShellWords(String cmd) {
    final words = <String>[];
    final buf = StringBuffer();
    String? quote;
    var hasWord = false;
    for (var i = 0; i < cmd.length; i++) {
      final ch = cmd[i];
      if (quote != null) {
        if (ch == quote) {
          quote = null;
        } else {
          buf.write(ch);
        }
        hasWord = true;
        continue;
      }
      if (ch == "'" || ch == '"') {
        quote = ch;
        hasWord = true;
        continue;
      }
      if (ch == ' ' || ch == '\t') {
        if (hasWord || buf.isNotEmpty) {
          words.add(buf.toString());
          buf.clear();
          hasWord = false;
        }
        continue;
      }
      buf.write(ch);
      hasWord = true;
    }
    if (quote != null) return null;
    if (hasWord || buf.isNotEmpty) words.add(buf.toString());
    return words;
  }
}
