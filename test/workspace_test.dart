import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:cyber_buddy/security/workspace.dart';

void main() {
  late Directory tmp;
  late Workspace ws;

  setUp(() {
    tmp = Directory.systemTemp.createTempSync('cb_ws_test');
    ws = Workspace.open('${tmp.path}/workspace');
  });

  tearDown(() {
    tmp.deleteSync(recursive: true);
  });

  group('traversal protection', () {
    test('rejects simple .. traversal', () {
      expect(() => ws.resolve('a/../../etc/passwd'),
          throwsA(isA<SecurityError>()));
    });

    test('rejects leading .. escape', () {
      expect(() => ws.resolve('../../outside.txt'),
          throwsA(isA<SecurityError>()));
    });

    test('rejects absolute paths', () {
      expect(() => ws.resolve('/etc/passwd'), throwsA(isA<SecurityError>()));
      expect(() => ws.resolve('C:/Windows/system32/config'),
          throwsA(isA<SecurityError>()));
    });

    test('rejects empty and root-only paths', () {
      expect(() => ws.resolve(''), throwsA(isA<SecurityError>()));
      expect(() => ws.resolve('.'), throwsA(isA<SecurityError>()));
      expect(() => ws.resolve('./.'), throwsA(isA<SecurityError>()));
    });

    test('read_file outside via traversal is blocked', () {
      final outside = File('${tmp.path}/secret.txt')
        ..writeAsStringSync('top secret');
      expect(
        () => ws.readFile('../secret.txt'),
        throwsA(isA<SecurityError>()),
      );
      // sanity: the file really exists outside
      expect(outside.existsSync(), isTrue);
    });

    test('delete_file outside via traversal is blocked', () {
      final outside = File('${tmp.path}/victim.txt')..writeAsStringSync('x');
      expect(
          () => ws.deleteFile('../victim.txt'), throwsA(isA<SecurityError>()));
      expect(outside.existsSync(), isTrue);
    });
  });

  group('symlink protection', () {
    test('rejects symlink pointing outside the workspace', () {
      final outside = File('${tmp.path}/outside.txt')
        ..writeAsStringSync('secret');
      final link = Link('${ws.canonicalRoot}/evil.txt');
      link.createSync(outside.path);
      expect(() => ws.readFile('evil.txt'), throwsA(isA<SecurityError>()));
      expect(() => ws.resolve('evil.txt'), throwsA(isA<SecurityError>()));
    });

    test('rejects symlinked directories pointing outside', () {
      final outsideDir = Directory('${tmp.path}/etc')..createSync();
      File('${outsideDir.path}/passwd').writeAsStringSync('root:x:0:0');
      final link = Link('${ws.canonicalRoot}/etc');
      link.createSync(outsideDir.path);
      expect(() => ws.readFile('etc/passwd'), throwsA(isA<SecurityError>()));
      expect(() => ws.listDir('etc'), throwsA(isA<SecurityError>()));
    });

    test('rejects write through symlink escape', () {
      final outsideDir = Directory('${tmp.path}/dropper')..createSync();
      final link = Link('${ws.canonicalRoot}/out');
      link.createSync(outsideDir.path);
      expect(
        () => ws.writeFile('out/payload.txt', 'pwned'),
        throwsA(isA<SecurityError>()),
      );
      expect(File('${outsideDir.path}/payload.txt').existsSync(), isFalse);
    });
  });

  group('normal operations', () {
    test('write/read roundtrip inside workspace', () {
      ws.writeFile('notes/todo.md', '# hello\n- item');
      expect(ws.readFile('notes/todo.md'), contains('hello'));
      expect(ws.listDir('').contains('notes/'), isTrue);
      expect(ws.listDir('notes').contains('todo.md'), isTrue);
    });

    test('overwrite works and delete removes', () {
      ws.writeFile('a.txt', 'one');
      ws.writeFile('a.txt', 'two');
      expect(ws.readFile('a.txt'), 'two');
      ws.deleteFile('a.txt');
      expect(() => ws.readFile('a.txt'), throwsA(isA<SecurityError>()));
    });

    test('unicode content survives roundtrip', () {
      ws.writeFile('u.txt', 'héllo 世界 🌍');
      expect(ws.readFile('u.txt'), 'héllo 世界 🌍');
    });

    test('nested paths are fine without ..', () {
      ws.writeFile('a/b/c.txt', 'deep');
      expect(ws.readFile('a/b/c.txt'), 'deep');
    });
  });

  group('list_dir hardening', () {
    test('symlink entries are reported and not followed', () {
      final outside = File('${tmp.path}/o.txt')..writeAsStringSync('s');
      Link('${ws.canonicalRoot}/ln.txt').createSync(outside.path);
      ws.writeFile('real.txt', 'r');
      final listed = ws.listDir('');
      expect(listed.any((e) => e.startsWith('ln.txt')), isTrue);
      // reading through the link must still be refused
      expect(() => ws.readFile('ln.txt'), throwsA(isA<SecurityError>()));
    });
  });
}
