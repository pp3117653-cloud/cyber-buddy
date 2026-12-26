import 'dart:convert';
import 'dart:io';

import 'package:crypto/crypto.dart';

/// Append-only, hash-chained, tamper-evident audit ledger.
/// Ported from Python `hitl.AuditLedger`.
///
/// Each line is `timestamp \t payload-json \t sha256(prevHash + payload)`.
/// [verify] recomputes the chain from GENESIS and fails on any edit.
class AuditLedger {
  final String path;
  String _prev;

  AuditLedger(this.path) : _prev = _tailHash(path) ?? 'GENESIS';

  static String? _tailHash(String path) {
    final f = File(path);
    if (!f.existsSync()) return null;
    final lines = f.readAsLinesSync();
    if (lines.isEmpty) return null;
    final parts = lines.last.split('\t');
    return parts.length >= 3 ? parts.last : null;
  }

  /// Appends [rec] and returns its chain hash.
  String append(Map<String, dynamic> rec) {
    final payload = jsonEncode(_sorted(rec));
    final h = sha256.convert(utf8.encode('$_prev$payload')).toString();
    final f = File(path);
    final parent = f.parent;
    if (!parent.existsSync()) parent.createSync(recursive: true);
    f.writeAsStringSync(
      '${DateTime.now().toIso8601String()}\t$payload\t$h\n',
      mode: FileMode.append,
    );
    _prev = h;
    return h;
  }

  bool verify() {
    final f = File(path);
    if (!f.existsSync()) return true;
    var prev = 'GENESIS';
    for (final line in f.readAsLinesSync()) {
      if (line.trim().isEmpty) continue;
      final parts = line.split('\t');
      if (parts.length < 3) return false;
      final payload = parts[1];
      final h = parts.last;
      final expected =
          sha256.convert(utf8.encode('$prev$payload')).toString();
      if (expected != h) return false;
      prev = h;
    }
    return true;
  }

  static Map<String, dynamic> _sorted(Map<String, dynamic> m) {
    final keys = m.keys.toList()..sort();
    return {for (final k in keys) k: m[k]};
  }
}
