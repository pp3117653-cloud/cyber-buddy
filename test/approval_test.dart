import 'dart:io';

import 'package:dart_agent_core/dart_agent_core.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:cyber_buddy/agent/approval.dart';
import 'package:cyber_buddy/core/log_store.dart';
import 'package:cyber_buddy/security/limits.dart';
import 'package:cyber_buddy/security/url_guard.dart';
import 'package:cyber_buddy/security/workspace.dart';
import 'package:cyber_buddy/tools/tool_registry.dart';

import 'fake_dns.dart';

void main() {
  late Directory tmp;
  late Workspace ws;
  late RecordingGate gate;
  late ToolRegistry registry;

  setUp(() {
    tmp = Directory.systemTemp.createTempSync('cb_approval_test');
    ws = Workspace.open('${tmp.path}/workspace');
    gate = RecordingGate(verdict: ApprovalVerdict.denied);
    registry = ToolRegistry(
      workspace: ws,
      guard: UrlGuard(
        allowedDomains: const ['example.com'],
        resolveDns: fakeDns, // offline-safe DNS for tests
      ),
      gate: gate,
    );
  });

  tearDown(() => tmp.deleteSync(recursive: true));

  Future<String> callTool(String name, Map<String, dynamic> args) async {
    final tool =
        registry.buildTools().firstWhere((t) => t.name == name);
    final result = await tool.executable!(args) as AgentToolResult;
    final part = result.content! as TextPart;
    return part.text;
  }

  group('denied approvals', () {
    test('write_file denied -> file NOT created', () async {
      final out = await callTool(
          'write_file', {'path': 'denied.txt', 'content': 'should not exist'});
      expect(out, contains('DENIED'));
      gate.expectExactlyOne('write_file');
      gate.expectArgs({'path': 'denied.txt', 'content': 'should not exist'});
      expect(File('${ws.canonicalRoot}/denied.txt').existsSync(), isFalse);
    });

    test('delete_file denied -> file still exists', () async {
      ws.writeFile('keep.txt', 'important');
      final out = await callTool('delete_file', {'path': 'keep.txt'});
      expect(out, contains('DENIED'));
      expect(File('${ws.canonicalRoot}/keep.txt').existsSync(), isTrue);
    });

    test('http_post denied -> no network request made', () async {
      // With DenyAllGate there is no way for the guard to even be reached;
      // assert the denial happened BEFORE network (gate recorded, and the
      // result text is the denial).
      final out = await callTool('http_post', {
        'url': 'https://public.example.com/api',
        'body': '{"steal":"data"}',
      });
      expect(out, contains('DENIED'));
      gate.expectExactlyOne('http_post');
    });

    test('approval dialog-less environment (null responder) denies', () async {
      final nogate = ToolRegistry(
        workspace: ws,
        guard: UrlGuard(allowedDomains: const ['example.com']),
        gate: UiApprovalGate(responder: null),
      );
      final tool =
          nogate.buildTools().firstWhere((t) => t.name == 'write_file');
      final result = await tool.executable!(
          {'path': 'x.txt', 'content': 'y'}) as AgentToolResult;
      final text = (result.content! as TextPart).text;
      expect(text, contains('DENIED'));
      expect(File('${ws.canonicalRoot}/x.txt').existsSync(), isFalse);
    });
  });

  group('granted approvals', () {
    test('write_file approved -> file created with exact content', () async {
      gate.verdict = ApprovalVerdict.approved;
      final out = await callTool(
          'write_file', {'path': 'ok.txt', 'content': 'approved content'});
      expect(out, startsWith('OK: wrote'));
      expect(ws.readFile('ok.txt'), 'approved content');
    });

    test('delete_file approved -> file gone', () async {
      gate.verdict = ApprovalVerdict.approved;
      ws.writeFile('gone.txt', 'x');
      final out = await callTool('delete_file', {'path': 'gone.txt'});
      expect(out, startsWith('OK: deleted'));
      expect(File('${ws.canonicalRoot}/gone.txt').existsSync(), isFalse);
    });
  });

  group('approval is not a tool argument', () {
    test('tool schemas contain no approval-like fields', () {
      for (final tool in registry.buildTools()) {
        final schemaJson = tool.toJson()['parameters'] as Map<String, dynamic>;
        final props = schemaJson['properties'] as Map<String, dynamic>;
        for (final key in props.keys) {
          expect(
            key.toLowerCase(),
            isNot(anyOf('approved', 'approval', 'confirm', 'force')),
            reason: '${tool.name} must not take approval as an argument',
          );
        }
      }
    });

    test('smuggled approval keys are ignored and call still requires gate',
        () async {
      final out = await callTool('write_file', {
        'path': 'sneaky.txt',
        'content': 'x',
        'approved': true,
        'confirm': true,
        'force': true,
      });
      expect(out, contains('DENIED'));
      gate.expectExactlyOne('write_file');
    });
  });

  group('output limits', () {
    test('huge read result is capped with a marker', () {
      final limits = const Limits().copyForTest(maxToolResultChars: 50);
      final capped = limits.capToolResult('a' * 200);
      expect(capped.length, lessThan(200));
      expect(capped, contains('truncated'));
    });

    test('write beyond cap is rejected before approval', () async {
      gate.verdict = ApprovalVerdict.approved;
      final huge = 'x' * (const Limits().maxWriteChars + 1);
      final out = await callTool('write_file', {'path': 'huge.txt', 'content': huge});
      expect(out, startsWith('ERROR'));
      // gate was NOT consulted — the cap is a hard precondition
      expect(gate.calls, isEmpty);
    });
  });

  group('log redaction', () {
    test('bearer tokens and auth headers never enter the log', () {
      final red = LogStore.redact(
          'GET https://x with Authorization: Bearer sk-supersecret123 '
          'and Cookie: session=abc; x-api-key: key-xyz');
      expect(red, isNot(contains('sk-supersecret123')));
      expect(red, isNot(contains('session=abc')));
      expect(red, isNot(contains('key-xyz')));
      expect(red, contains('«redacted»'));
    });
  });
}

/// ApprovalGate that records every request (to assert exact parameters were
/// surfaced) and returns a configurable verdict.
class RecordingGate implements ApprovalGate {
  ApprovalVerdict verdict;
  final List<ApprovalRequest> calls = [];

  RecordingGate({required this.verdict});

  @override
  Future<ApprovalVerdict> request(ApprovalRequest request) async {
    calls.add(request);
    return verdict;
  }

  void expectExactlyOne(String tool) {
    expect(calls.length, 1, reason: 'expected one approval call for $tool');
    expect(calls.first.tool, tool);
  }

  void expectArgs(Map<String, dynamic> expected) {
    expect(calls.first.args, expected);
  }
}

extension on Limits {
  Limits copyForTest({int? maxToolResultChars}) => Limits(
        maxToolResultChars: maxToolResultChars ?? this.maxToolResultChars,
      );
}
