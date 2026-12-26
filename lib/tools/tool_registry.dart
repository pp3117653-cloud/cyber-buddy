import 'dart:convert';

import 'package:dart_agent_core/dart_agent_core.dart';
import 'package:http/http.dart' as http;

import '../agent/approval.dart';
import '../security/governance.dart';
import '../security/kill_switch.dart';
import '../security/limits.dart';
import '../security/provenance.dart';
import '../security/risk.dart';
import '../security/url_guard.dart';
import '../security/workspace.dart';
import 'device_tools.dart';

/// Builds the seven Cyber Buddy tools against the real dart_agent_core
/// `Tool` API (ToolParameterMode.object: the executable receives the decoded
/// JSON-arguments Map).
///
/// Security wiring:
///  * every file path goes through [Workspace.resolve] (traversal/symlink);
///  * every URL goes through [UrlGuard.check] (https + allowlist + private-IP);
///  * write_file / delete_file / http_post call [gate] BEFORE doing anything;
///    the gate is captured in the closure — approval can never be passed in
///    as a tool argument, and any such argument from the model is ignored;
///  * all results pass through [Limits.capToolResult] (output-size cap);
///  * hostile arguments cause a tool-level error result (isError), never a
///    crash of the agent loop.
class ToolRegistry {
  final Workspace workspace;
  final UrlGuard guard;
  final ApprovalGate gate;
  final Limits limits;

  /// Model-independent control plane (governance tripwires).
  /// Defaults to the standard Cyber Buddy tripwire set; injectable
  /// for tests. One instance per run (see ChatController).
  final RuntimeGovernance governance;

  /// Provenance flow controller: privileged tools are
  /// write_file/delete_file/http_post.
  final FlowController flow;

  /// Taint accumulated from data-access tools in this run. Privileged
  /// sinks check this flow before executing.
  Taint runTaint = const Taint();

  /// Optional audit hook (hash-chained ledger in the app; no-op in tests).
  final void Function(Map<String, dynamic> record)? audit;

  /// Optional security log hook (redacted activity log in the app).
  final void Function(String message)? onSecurityLog;

  /// Optional file-based kill switch (survives restart). When tripped,
  /// every tool call is refused — fail closed.
  final KillSwitch? killSwitch;

  ToolRegistry({
    required this.workspace,
    required this.guard,
    required this.gate,
    Limits? limits,
    RuntimeGovernance? governance,
    this.flow = const FlowController({'write_file', 'delete_file', 'http_post'}),
    this.audit,
    this.onSecurityLog,
    this.killSwitch,
  })  : limits = limits ?? const Limits(),
        governance = governance ?? RuntimeGovernance(audit: audit);

  /// Tool names that require UI approval before execution.
  static const approvalRequired = {'write_file', 'delete_file', 'http_post'};

  /// All seven tools as dart_agent_core [Tool]s.
  List<Tool> buildTools() {
    return [
      _listDir(),
      _readFile(),
      _writeFile(),
      _deleteFile(),
      _deviceInfo(),
      _fetchUrl(),
      _httpPost(),
    ];
  }

  // ---------- helpers ----------

  // ---------- ethics-layer helpers (ported Python reference) ----------

  /// Admits a tool call through governance. Returns null when allowed,
  /// otherwise an error result the model sees. Fail-closed: any
  /// governance exception denies the call.
  AgentToolResult? _governanceGate(
      String tool, Map<String, dynamic> args, double risk) {
    final ks = killSwitch;
    if (ks != null && ks.tripped()) {
      final msg = 'BLOCKED: kill switch is tripped. '
          'All agent tools are disabled until the operator resets it.';
      onSecurityLog?.call(msg);
      return _text(msg);
    }
    try {
      final decision = governance.admit(BoundaryEvent(
        kind: 'tool_call',
        target: tool,
        args: args,
        risk: risk,
      ));
      if (decision.allow) return null;
      // Tool-chain-only escalations on approval-gated tools proceed to
      // the human dialog (which shows the containment level): the
      // approval declassifies the flow explicitly. Every other denial
      // (destructive payload, scope, loop, risk budget) hard-blocks.
      if (approvalRequired.contains(tool) &&
          decision.reasons.isNotEmpty &&
          decision.reasons.every((r) => r.startsWith('tool_chain:'))) {
        return null;
      }
      final msg = 'BLOCKED by governance: ${decision.reasons.join('; ')} '
          '(containment=${decision.containment.name}). '
          'Do not retry the same call.';
      onSecurityLog?.call(msg);
      audit?.call({
        'type': 'governance_block',
        'tool': tool,
        'reasons': decision.reasons,
        'containment': decision.containment.name,
      });
      return _text(msg);
    } catch (e) {
      final msg = 'BLOCKED by governance error (fail-closed): $e';
      onSecurityLog?.call(msg);
      return _text(msg);
    }
  }

  /// Wraps external data, merges its taint into the run, fences it for
  /// the model, and caps size. Trusted/user-directed output is NOT
  /// fenced (benign results stay byte-identical).
  String _fenced(String raw, String source, {String label = 'output'}) {
    final wrapped = flow.wrapUntrusted(raw, source);
    runTaint = runTaint.merge(wrapped.taint);
    final hits = scanInjection(raw);
    if (hits.isNotEmpty) {
      onSecurityLog?.call(
          'injection pattern detected in $source (${hits.length} hits)');
      audit?.call({
        'type': 'injection_detected',
        'source': source,
        'patterns': hits,
      });
    }
    return limits.capToolResult(fence(wrapped), label: label);
  }

  /// Human approval for a privileged tool, with risk/taint/containment
  /// surfaced in the dialog. Governance-escalated calls (e.g. a
  /// data-access -> sink chain) arrive here too: approval declassifies
  /// the flow explicitly — the human sees exactly what was requested.
  Future<AgentToolResult?> _requireApproval({
    required String tool,
    required Map<String, dynamic> args,
    required List<String> summaryLines,
  }) async {
    final verdict = await gate.request(ApprovalRequest(
      tool: tool,
      args: args,
      summaryLines: summaryLines,
      risk: riskLevelForTool(tool).name,
      taintSummary: runTaint.level >= Trust.untrusted
          ? '${Trust.label(runTaint.level)}: ${runTaint.sources.join(', ')}'
          : '',
      containment: governance.state.containment.value >=
              Containment.l3RequireApproval.value
          ? governance.state.containment.name
          : '',
    ));
    // The human has now seen this call (approve or deny): clear any
    // governance escalation so the session is not poisoned forever.
    governance.humanAck(tool);
    if (verdict == ApprovalVerdict.approved) {
      return null;
    }
    return _text('DENIED by user: $tool was not executed. '
        'Do not retry the same call without asking the user.');
  }

  /// Taint check for the exfiltration sink. http_post on TAINTED flow
  /// (untrusted data that matched an injection pattern) is blocked
  /// outright — even approval cannot declassify exfiltration of
  /// injection-tainted data. Merely-untrusted flow (benign file/web
  /// content) proceeds to the approval dialog, which declassifies it
  /// explicitly with the provenance shown.
  /// (write_file/delete_file stay local to the sandbox and remain
  /// approvable either way.)
  AgentToolResult? _taintBlockFor(String tool) {
    if (tool != 'http_post') return null;
    if (runTaint.level < Trust.tainted) return null;
    final check = flow.check(tool, runTaint);
    if (check.ok) return null;
    final msg = 'BLOCKED: ${check.reason}. Refusing to send '
        'injection-tainted data to the network.';
    onSecurityLog?.call(msg);
    audit?.call({
      'type': 'taint_block',
      'tool': tool,
      'reason': check.reason,
      'sources': runTaint.sources,
    });
    return _text(msg);
  }

  Tool _tool(String name, String description, Map<String, dynamic> schema,
      Future<AgentToolResult> Function(Map<String, dynamic> args) fn) {
    return Tool(
      name: name,
      description: description,
      parameters: schema,
      parameterMode: ToolParameterMode.object,
      executable: (Map<String, dynamic> args) async {
        try {
          return await fn(args);
        } catch (e) {
          // Any failure (SecurityError included) becomes a tool error so the
          // agent loop keeps running and the model sees the denial.
          return AgentToolResult(
            content: TextPart('ERROR: ${e.toString()}'),
          );
        }
      },
    );
  }

  AgentToolResult _text(String s) => AgentToolResult(content: TextPart(s));

  // ---------- 1. list_dir ----------

  Tool _listDir() => _tool(
    'list_dir',
    'List entries of a directory inside the app workspace. '
        'Paths are relative to the workspace root. Empty path lists the root.',
    _schema(obj: {
      'path': _prop('string', 'Directory path relative to workspace root'),
    }, required: []),
    (args) async {
      final path = _stringArg(args, 'path') ?? '';
      final blocked = _governanceGate('list_dir', args, riskForTool('list_dir'));
      if (blocked != null) return blocked;
      final entries = workspace.listDir(path);
      final joined = entries.isEmpty ? '(empty directory)' : entries.join('\n');
      // Directory listings are structural metadata: record provenance
      // (for chain detection) without fencing the listing itself.
      runTaint = runTaint.merge(flow.wrapUntrusted(joined, 'tool:list_dir').taint);
      return _text(limits.capToolResult(joined, label: 'list_dir'));
    },
  );

  // ---------- 2. read_file ----------

  Tool _readFile() => _tool(
    'read_file',
    'Read a text file inside the app workspace. '
        'Path is relative to the workspace root.',
    _schema(obj: {
      'path': _prop('string', 'File path relative to workspace root'),
    }, required: ['path']),
    (args) async {
      final path = _requiredString(args, 'path');
      final blocked = _governanceGate('read_file', args, riskForTool('read_file'));
      if (blocked != null) return blocked;
      final content = workspace.readFile(path);
      return _text(_fenced(content, 'tool:read_file:$path', label: 'read_file'));
    },
  );

  // ---------- 3. write_file (approval) ----------

  Tool _writeFile() => _tool(
    'write_file',
    'Create or overwrite a text file inside the app workspace. '
        'REQUIRES user approval each call. Path is relative to the workspace.',
    _schema(obj: {
      'path': _prop('string', 'File path relative to workspace root'),
      'content': _prop('string', 'Full file content to write'),
    }, required: ['path', 'content']),
    (args) async {
      final path = _requiredString(args, 'path');
      final content = args['content']?.toString() ?? '';
      // Hard preconditions BEFORE approval: never bother the user with a
      // call that is doomed to fail (bad path / oversized content).
      final capped = limits.capWrite(content); // may throw FormatException
      workspace.resolve(path); // may throw SecurityError
      final blocked = _governanceGate('write_file', args, riskForTool('write_file'));
      if (blocked != null) return blocked;
      // Approval with exact parameters shown to the user.
      final denied = await _requireApproval(
        tool: 'write_file',
        args: {'path': path, 'content': content},
        summaryLines: [
          'path: ${_preview(path, 200)}',
          'content: ${content.length} chars — first line: '
              '${_preview(content, 160)}',
        ],
      );
      if (denied != null) return denied;
      workspace.writeFile(path, capped);
      return _text('OK: wrote ${capped.length} chars to $path');
    },
  );

  // ---------- 4. delete_file (approval) ----------

  Tool _deleteFile() => _tool(
    'delete_file',
    'Delete a file (or empty directory tree) inside the app workspace. '
        'REQUIRES user approval each call.',
    _schema(obj: {
      'path': _prop('string', 'File path relative to workspace root'),
    }, required: ['path']),
    (args) async {
      final path = _requiredString(args, 'path');
      // Validate the path BEFORE approval (fail fast on traversal).
      workspace.resolve(path);
      final blocked = _governanceGate('delete_file', args, riskForTool('delete_file'));
      if (blocked != null) return blocked;
      final denied = await _requireApproval(
        tool: 'delete_file',
        args: {'path': path},
        summaryLines: ['path: ${_preview(path, 200)}'],
      );
      if (denied != null) return denied;
      workspace.deleteFile(path);
      return _text('OK: deleted $path');
    },
  );

  // ---------- 5. device_info ----------

  Tool _deviceInfo() => _tool(
    'device_info',
    'Read basic, non-identifying device info: platform, app workspace path '
        'name, Flutter/Dart versions, and current workspace file count.',
    _schema(obj: {}, required: []),
    (args) async {
      final blocked = _governanceGate('device_info', args, riskForTool('device_info'));
      if (blocked != null) return blocked;
      final info = DeviceInfo.collect(workspace);
      runTaint = runTaint.merge(
          flow.wrapUntrusted(limits.capJson(info, 'device_info'), 'tool:device_info').taint);
      return _text(limits.capJson(info, 'device_info'));
    },
  );

  // ---------- 6. fetch_url ----------

  Tool _fetchUrl() => _tool(
    'fetch_url',
    'Fetch a web page over HTTPS from an allowlisted domain. '
        'Private/internal addresses, non-https, and non-allowlisted domains '
        'are blocked. Redirects are re-validated. Response size is capped.',
    _schema(obj: {
      'url': _prop('string', 'HTTPS URL on an allowlisted domain'),
    }, required: ['url']),
    (args) async {
      final url = _requiredString(args, 'url');
      final blocked = _governanceGate('fetch_url', args, riskForTool('fetch_url'));
      if (blocked != null) return blocked;
      final body = await guard.fetchUrl(url, client: http.Client());
      return _text(_fenced(body, 'tool:fetch_url:$url', label: 'fetch_url'));
    },
  );

  // ---------- 7. http_post (approval) ----------

  Tool _httpPost() => _tool(
    'http_post',
    'POST a JSON body to an HTTPS endpoint on an allowlisted domain. '
        'REQUIRES user approval each call. Redirects are re-validated; '
        'response size is capped.',
    _schema(obj: {
      'url': _prop('string', 'HTTPS URL on an allowlisted domain'),
      'body': _prop('string', 'JSON string to send as the request body'),
      'headers': {
        'type': 'object',
        'description': 'Optional extra headers (values must be strings).',
        'additionalProperties': {'type': 'string'},
      },
    }, required: ['url', 'body']),
    (args) async {
      final url = _requiredString(args, 'url');
      final body = args['body']?.toString() ?? '';

      // Hard preconditions BEFORE approval: the user must never be asked to
      // approve a call the guard would refuse anyway.
      await guard.check(url);
      jsonDecode(body); // must be valid JSON
      final headers = <String, String>{};
      final rawHeaders = args['headers'];
      if (rawHeaders is Map) {
        rawHeaders.forEach((k, v) {
          final key = k.toString();
          if (_blockedHeaders.contains(key.toLowerCase())) {
            throw SecurityError('header not allowed: $key');
          }
          headers[key] = v.toString();
        });
      }

      // Injection screening of the outgoing body itself.
      final bodyHits = scanInjection(body);
      if (bodyHits.isNotEmpty) {
        runTaint = runTaint.merge(Taint(Trust.tainted,
            ['tool:http_post:body', for (final h in bodyHits) 'injection:$h']));
        onSecurityLog?.call(
            'injection pattern detected in http_post body (${bodyHits.length} hits)');
      }
      final blocked = _governanceGate('http_post', args, riskForTool('http_post'));
      if (blocked != null) return blocked;
      final taintBlocked = _taintBlockFor('http_post');
      if (taintBlocked != null) return taintBlocked;
      final denied = await _requireApproval(
        tool: 'http_post',
        args: {'url': url, 'body': body, 'headers': headers},
        summaryLines: [
          'url: ${_preview(url, 200)}',
          'body: ${_preview(body, 300)}',
          if (headers.isNotEmpty) 'headers: ${headers.keys.toList().join(', ')}',
        ],
      );
      if (denied != null) return denied;
      final resp = await guard.postJson(url, body,
          headers: headers, client: http.Client());
      return _text(limits.capToolResult(resp, label: 'http_post'));
    },
  );

  // ---------- schema helpers ----------

  static const _blockedHeaders = {
    'authorization', 'cookie', 'set-cookie', 'proxy-authorization',
  };

  Map<String, dynamic> _prop(String type, String description) =>
      {'type': type, 'description': description};

  Map<String, dynamic> _schema({
    required Map<String, dynamic> obj,
    required List<String> required,
  }) =>
      {
        'type': 'object',
        'properties': obj,
        'required': required,
        // Nothing here is approval-related: approval is structurally
        // impossible to influence from the model side.
        'additionalProperties': false,
      };

  String _requiredString(Map<String, dynamic> args, String key) {
    final v = args[key];
    if (v == null || v.toString().trim().isEmpty) {
      throw SecurityError('missing required argument: $key');
    }
    return v.toString();
  }

  String? _stringArg(Map<String, dynamic> args, String key) =>
      args[key]?.toString();

  String _preview(String s, int max) =>
      s.length <= max ? s : '${s.substring(0, max)}…';
}
