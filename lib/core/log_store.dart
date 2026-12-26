import 'dart:convert';
import 'dart:io';

enum LogLevel { info, tool, warn, security, error }

/// Ring-buffer activity log.
///
/// SECURITY: never log the API key, Authorization headers, or file contents.
/// The [redact] filter drops or masks anything suspicious before storing.
class LogStore {
  final List<LogEntry> _entries = [];
  final int capacity;
  final void Function(List<LogEntry>)? onAppend;

  LogStore({this.capacity = 300, this.onAppend});

  static const _sensitiveHeaderKeys = [
    'authorization',
    'proxy-authorization',
    'cookie',
    'set-cookie',
    'x-api-key',
  ];

  Iterable<Map<String, dynamic>> entries() =>
      _entries.map((e) => e.toMap());
  void info(String message) => _add(LogLevel.info, message);
  void tool(String message) => _add(LogLevel.tool, message);
  void warn(String message) => _add(LogLevel.warn, message);
  void security(String message) => _add(LogLevel.security, message);
  void error(String message) => _add(LogLevel.error, message);

  void _add(LogLevel level, String message) {
    final safe = redact(message);
    _entries.add(LogEntry(DateTime.now(), level, safe));
    if (_entries.length > capacity) _entries.removeAt(0);
    onAppend?.call(_entries);
  }

  /// Masks sensitive header values and obvious key material.
  static String redact(String input) {
    var out = input;
    for (final k in _sensitiveHeaderKeys) {
      final re = RegExp('$k\\s*:\\s*[^,\\n}]+', caseSensitive: false);
      out = out.replaceAllMapped(re, (m) => '$k: «redacted»');
    }
    // Bearer tokens anywhere.
    out = out.replaceAll(
        RegExp(r'Bearer\s+[A-Za-z0-9._\-]+', caseSensitive: false),
        'Bearer «redacted»');
    // sk- style API keys.
    out = out.replaceAll(RegExp(r'sk-[A-Za-z0-9]{8,}'), 'sk-«redacted»');
    return out;
  }
}

class LogEntry {
  final DateTime at;
  final LogLevel level;
  final String message;
  const LogEntry(this.at, this.level, this.message);

  Map<String, dynamic> toMap() => {
        'at': at.toIso8601String(),
        'level': level.name,
        'message': message,
      };
}

/// Optional JSONL persistence under app docs (device-local only).
class LogPersistence {
  final String path;
  LogPersistence(this.path);

  void append(List<Map<String, dynamic>> entries) {
    final f = File(path);
    final buf = StringBuffer();
    for (final e in entries) {
      buf.writeln(jsonEncode(e));
    }
    f.writeAsStringSync(buf.toString(), mode: FileMode.append);
  }
}
