import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:cyber_buddy/core/session_store.dart';

/// Regression tests for the on-device launch crash: corrupt persisted
/// state must never take the app down at startup or when opening a chat.
void main() {
  late Directory tmp;
  late Directory sessionsDir;

  setUp(() {
    tmp = Directory.systemTemp.createTempSync('cb_startup');
    sessionsDir = Directory('${tmp.path}/sessions');
  });

  tearDown(() {
    if (tmp.existsSync()) tmp.deleteSync(recursive: true);
  });

  test('loadState survives a corrupt session file', () {
    final store = SessionStore(sessionsDir);
    File('${sessionsDir.path}/broken.json').writeAsStringSync('not json{{{');
    final state = store.loadState('broken');
    expect(state.history.messages, isEmpty);
  });

  test('loadState survives a session file with the wrong shape', () {
    final store = SessionStore(sessionsDir);
    File('${sessionsDir.path}/wrong.json')
        .writeAsStringSync('{"hello": "world"}');
    final state = store.loadState('wrong');
    expect(state.history.messages, isEmpty);
  });

  test('listSessions skips corrupt files instead of crashing', () {
    final store = SessionStore(sessionsDir);
    File('${sessionsDir.path}/broken.json').writeAsStringSync('garbage');
    expect(store.listSessions(), isEmpty);
  });
}
