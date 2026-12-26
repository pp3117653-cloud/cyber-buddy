import 'dart:convert';

import 'package:dart_agent_core/dart_agent_core.dart';
import 'package:http/http.dart' as http;

import '../agent/approval.dart';
import '../security/limits.dart';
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

  ToolRegistry({
    required this.workspace,
    required this.guard,
    required this.gate,
    Limits? limits,
  }) : limits = limits ?? const Limits();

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
      final entries = workspace.listDir(path);
      return _text(limits.capToolResult(
        entries.isEmpty ? '(empty directory)' : entries.join('\n'),
        label: 'list_dir',
      ));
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
      final content = workspace.readFile(path);
      return _text(limits.capToolResult(content, label: 'read_file'));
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
      // Approval with exact parameters shown to the user.
      final verdict = await gate.request(ApprovalRequest(
        tool: 'write_file',
        args: {'path': path, 'content': content},
        summaryLines: [
          'path: ${_preview(path, 200)}',
          'content: ${content.length} chars — first line: '
              '${_preview(content, 160)}',
        ],
      ));
      if (verdict != ApprovalVerdict.approved) {
        return _text('DENIED by user: write_file was not executed. '
            'Do not retry the same call without asking the user.');
      }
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
      final verdict = await gate.request(ApprovalRequest(
        tool: 'delete_file',
        args: {'path': path},
        summaryLines: ['path: ${_preview(path, 200)}'],
      ));
      if (verdict != ApprovalVerdict.approved) {
        return _text('DENIED by user: delete_file was not executed. '
            'Do not retry the same call without asking the user.');
      }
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
      final info = DeviceInfo.collect(workspace);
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
      final body = await guard.fetchUrl(url, client: http.Client());
      return _text(limits.capToolResult(body, label: 'fetch_url'));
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

      final verdict = await gate.request(ApprovalRequest(
        tool: 'http_post',
        args: {'url': url, 'body': body, 'headers': headers},
        summaryLines: [
          'url: ${_preview(url, 200)}',
          'body: ${_preview(body, 300)}',
          if (headers.isNotEmpty) 'headers: ${headers.keys.toList().join(', ')}',
        ],
      ));
      if (verdict != ApprovalVerdict.approved) {
        return _text('DENIED by user: http_post was not executed. '
            'Do not retry the same call without asking the user.');
      }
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
