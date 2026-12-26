import 'dart:io';

/// File-based kill switch; survives process restart.
/// Checked on every tool call. Ported from Python `hitl.KillSwitch`.
class KillSwitch {
  final String path;
  KillSwitch(this.path);

  bool tripped() => File(path).existsSync();

  void trip([String reason = '']) {
    final f = File(path);
    final parent = f.parent;
    if (!parent.existsSync()) parent.createSync(recursive: true);
    f.writeAsStringSync('${DateTime.now().toIso8601String()}\t$reason\n');
  }

  void reset() {
    final f = File(path);
    if (f.existsSync()) f.deleteSync();
  }
}
