import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:dio/dio.dart';
import 'package:flutter/foundation.dart';

import 'package:dart_agent_core/dart_agent_core.dart';
import 'package:http/http.dart' as http;

import '../agent/agent_runner.dart';
import '../agent/approval.dart';
import '../agent/system_prompt.dart';
import '../core/log_store.dart';
import '../core/session_store.dart';
import '../core/settings.dart';
import '../chat/chat_models.dart';
import '../security/audit_ledger.dart';
import '../security/governance.dart';
import '../security/kill_switch.dart';
import '../security/limits.dart';
import '../security/url_guard.dart';
import '../security/workspace.dart';
import '../tools/tool_registry.dart';

/// Central controller for one chat session. ChangeNotifier for the UI.
class ChatController extends ChangeNotifier {
  final SettingsStore settingsStore;
  final SessionStore sessionStore;
  final Directory docsDir;
  final LogStore log;

  AppSettings settings;
  ChatSession? session;
  final List<ChatMessage> messages = [];

  RunStatus status = RunStatus.idle;
  String? lastError;

  CancelToken? _cancelToken;
  StreamSubscription<RunnerEvent>? _sub;
  int _historyLenBeforeRun = 0;
  String? _lastUserText;

  /// Pending approval surfaced to the UI, completed by the dialog.
  ApprovalRequest? pendingApproval;
  Completer<ApprovalVerdict>? _approvalCompleter;

  ChatController({
    required this.settingsStore,
    required this.sessionStore,
    required this.docsDir,
    required this.log,
    required this.settings,
  });

  // ---------------- session management ----------------

  void openSession(ChatSession s) {
    stopIfRunning();
    session = s;
    messages.clear();
    try {
      final state = sessionStore.loadState(s.id);
      for (final m in state.history.messages) {
        _hydrate(m);
      }
    } catch (e) {
      // Corrupt history must not crash the chat screen.
      log.error('could not load chat history: ${LogStore.redact(e.toString())}');
    }
    status = RunStatus.idle;
    lastError = null;
    notifyListeners();
  }

  ChatSession createSession() {
    final s = sessionStore.createSession();
    sessionStore.persistAgentState(s);
    openSession(s);
    return s;
  }

  void renameSession(String id, String title) {
    sessionStore.rename(id, title);
    if (session?.id == id) {
      session = sessionStore.metadata(id);
    }
    notifyListeners();
  }

  void deleteSession(String id) {
    if (session?.id == id) {
      stopIfRunning();
      session = null;
      messages.clear();
    }
    sessionStore.delete(id);
    notifyListeners();
  }

  // ---------------- agent construction ----------------

  /// Hash-chained audit ledger + kill switch (device-local, in docs dir).
  AuditLedger? _auditLedger;
  KillSwitch? _killSwitch;

  AuditLedger get auditLedger =>
      _auditLedger ??= AuditLedger('${docsDir.path}/audit.log');
  KillSwitch get killSwitch =>
      _killSwitch ??= KillSwitch('${docsDir.path}/AGENT_KILL');

  /// Trips the kill switch: every tool call is refused until reset.
  /// (Fail-closed, checked before each run and inside governance.)
  void tripKillSwitch([String reason = 'operator']) {
    killSwitch.trip(reason);
    log.security('kill switch tripped: $reason');
  }

  void resetKillSwitch() {
    killSwitch.reset();
    log.security('kill switch reset');
  }

  bool get killSwitchTripped => killSwitch.tripped();

  StatefulAgent _buildAgent() {
    final workspace = Workspace.open('${docsDir.path}/workspace');
    final guard = UrlGuard(allowedDomains: settings.allowedDomains);
    final gate = UiApprovalGate(responder: _askApproval);
    final registry = ToolRegistry(
      workspace: workspace,
      guard: guard,
      gate: gate,
      limits: const Limits(),
      governance: RuntimeGovernance(
          audit: (rec) => auditLedger.append(rec)),
      audit: (rec) => auditLedger.append(rec),
      onSecurityLog: log.security,
      killSwitch: killSwitch,
    );

    return StatefulAgent(
      name: 'CyberBuddy',
      systemPrompts: [
        SystemPrompts.build(
          allowedDomains: settings.allowedDomains,
          maxSteps: settings.maxSteps,
        )
      ],
      client: OpenAIClient(
        apiKey: settings.apiKey,
        baseUrl: settings.baseUrl,
        timeout: Duration(seconds: settings.timeoutSeconds),
        connectTimeout: const Duration(seconds: 30),
      ),
      modelConfig: ModelConfig(model: settings.model, maxTokens: 4096),
      state: sessionStore.loadState(session!.id),
      tools: registry.buildTools(),
      maxTurns: settings.maxSteps,
      autoSaveStateFunc: (state) {
        sessionStore.autoSave(session!, state);
      },
    );
  }

  // ---------------- send / stop / retry ----------------

  Future<void> send(String text) async {
    if (status == RunStatus.running) return;
    if (text.trim().isEmpty) return;
    if (session == null) createSession();

    messages.add(ChatMessage(
      id: 'u${DateTime.now().microsecondsSinceEpoch}',
      role: ChatRole.user,
      text: text.trim(),
    ));
    _lastUserText = text.trim();
    final assistant = ChatMessage(
      id: 'a${DateTime.now().microsecondsSinceEpoch}',
      role: ChatRole.assistant,
      text: '',
      streaming: true,
    );
    messages.add(assistant);
    _notify();

    await _run(() async {
      final agent = _buildAgent();
      _historyLenBeforeRun = agent.state.history.messages.length;
      final runner = AgentRunner(maxStepsDefault: settings.maxSteps);
      return runner.runTurn(
        agent,
        _lastUserText!,
        cancelToken: _cancelToken!,
      );
    });
  }

  /// Retry the last user turn: rolls the agent history back to just before
  /// the failed run and re-sends the same user message.
  Future<void> retry() async {
    if (status == RunStatus.running) return;
    if (_lastUserText == null || session == null) return;

    // Roll back history added by the failed run.
    final state = sessionStore.loadState(session!.id);
    if (state.history.messages.length > _historyLenBeforeRun) {
      state.history.messages
          .removeRange(_historyLenBeforeRun, state.history.messages.length);
      sessionStore.persistAgentState(session!);
    }
    // Remove trailing assistant message from the UI transcript.
    while (messages.isNotEmpty && messages.last.role != ChatRole.user) {
      messages.removeLast();
    }
    final assistant = ChatMessage(
      id: 'a${DateTime.now().microsecondsSinceEpoch}',
      role: ChatRole.assistant,
      text: '',
      streaming: true,
    );
    messages.add(assistant);
    _notify();

    await _run(() async {
      final agent = _buildAgent();
      _historyLenBeforeRun = agent.state.history.messages.length;
      final runner = AgentRunner(maxStepsDefault: settings.maxSteps);
      return runner.runTurn(
        agent,
        _lastUserText!,
        cancelToken: _cancelToken!,
      );
    });
  }

  Future<void> _run(Future<Stream<RunnerEvent>> Function() starter) async {
    status = RunStatus.running;
    lastError = null;
    _cancelToken = CancelToken();
    _notify();

    try {
      final stream = await starter();
      await for (final event in stream) {
        switch (event.kind) {
          case RunnerEventKind.streamText:
            _appendAssistantText(event.text);
            break;
          case RunnerEventKind.thought:
            log.info('agent thought recorded');
            break;
          case RunnerEventKind.toolCallRequested:
            messages.add(ChatMessage(
              id: 't${DateTime.now().microsecondsSinceEpoch}',
              role: ChatRole.tool,
              text: 'running…',
              toolName: event.toolName,
              argsJson: event.toolArgsJson,
            ));
            log.tool('tool call: ${event.toolName}');
            _notify();
            break;
          case RunnerEventKind.toolCallResult:
            _completeToolMessage(event.toolName ?? 'tool', event.text);
            break;
          case RunnerEventKind.runFinished:
            _finishAssistant();
            break;
          case RunnerEventKind.runCancelled:
            _finishAssistant(cancelled: true);
            log.warn('run cancelled by user');
            break;
          case RunnerEventKind.runFailed:
            break;
        }
      }
      if (status == RunStatus.running) status = RunStatus.idle;
    } catch (e) {
      _finishAssistant(failed: true);
      status = RunStatus.failed;
      lastError = LogStore.redact(e.toString());
      log.error('run failed: $lastError');
    } finally {
      _cancelToken = null;
      _sub = null;
      if (session != null) {
        sessionStore.persistAgentState(session!);
        session = sessionStore.metadata(session!.id);
      }
      _notify();
    }
  }

  /// Stop button: cancels the dio CancelToken inside the agent loop.
  void stopIfRunning() {
    if (_cancelToken != null && !_cancelToken!.isCancelled) {
      _cancelToken!.cancel('user requested stop');
    }
    if (status == RunStatus.running) {
      status = RunStatus.cancelled;
      _finishAssistant(cancelled: true);
      _notify();
    }
  }

  // ---------------- approval (never a tool argument) ----------------

  Future<ApprovalVerdict> _askApproval(ApprovalRequest request) async {
    status = RunStatus.awaitingApproval;
    pendingApproval = request;
    log.security('approval requested: ${request.tool}');
    _notify();
    _approvalCompleter = Completer<ApprovalVerdict>();
    final verdict = await _approvalCompleter!.future;
    pendingApproval = null;
    status = RunStatus.running;
    log.security(
        'approval ${verdict == ApprovalVerdict.approved ? "granted" : "denied"}'
        ': ${request.tool}');
    _notify();
    return verdict;
  }

  /// Called by the approval dialog. [approved] is the user's decision.
  void resolveApproval(bool approved) {
    _approvalCompleter?.complete(
        approved ? ApprovalVerdict.approved : ApprovalVerdict.denied);
    _approvalCompleter = null;
  }

  // ---------------- settings / connection test ----------------

  Future<void> saveSettings(AppSettings s) async {
    settings = s;
    await settingsStore.save(s);
    notifyListeners();
  }

  /// Tests the gateway: GET {base}/models then a 1-token chat completion.
  /// Never prints the key in the result.
  Future<String> testConnection() async {
    final base = settings.baseUrl.endsWith('/')
        ? settings.baseUrl.substring(0, settings.baseUrl.length - 1)
        : settings.baseUrl;
    final key = settings.apiKey;
    if (key.isEmpty) return 'No API key set — add it in Settings.';
    try {
      final modelsResp = await http.get(
        Uri.parse('$base/models'),
        headers: {'Authorization': 'Bearer $key'},
      ).timeout(const Duration(seconds: 20));
      if (modelsResp.statusCode == 200) {
        return 'OK: gateway reachable, /models returned 200.';
      }
      // fall through to a real completion probe
    } catch (_) {
      // fall through to a real completion probe
    }
    try {
      final resp = await http.post(
        Uri.parse('$base/chat/completions'),
        headers: {
          'Authorization': 'Bearer $key',
          'Content-Type': 'application/json',
        },
        body: jsonEncode({
          'model': settings.model,
          'messages': [
            {'role': 'user', 'content': 'ping'}
          ],
          'max_tokens': 1,
          'stream': false,
        }),
      ).timeout(Duration(seconds: settings.timeoutSeconds));
      if (resp.statusCode == 200) {
        return 'OK: chat/completions returned 200.';
      }
      return 'Failed: HTTP ${resp.statusCode} (body hidden).';
    } catch (e) {
      return 'Failed: ${LogStore.redact(e.toString())}';
    }
  }

  // ---------------- private helpers ----------------

  void _hydrate(LLMMessage m) {
    final json = m.toJson();
    if (m is UserMessage) {
      final text = _userTextOf(m);
      if (text.isNotEmpty) {
        _lastUserText = text;
        messages.add(ChatMessage(
          id: 'u${json['timestamp'] ?? DateTime.now().microsecondsSinceEpoch}',
          role: ChatRole.user,
          text: text,
        ));
      }
    } else if (m is ModelMessage) {
      messages.add(ChatMessage(
        id: 'a${json['timestamp'] ?? DateTime.now().microsecondsSinceEpoch}',
        role: ChatRole.assistant,
        text: m.textOutput ?? '',
      ));
    }
    // Tool-result messages are summarized in the transcript, not shown raw.
  }

  String _userTextOf(UserMessage m) {
    final buf = StringBuffer();
    for (final part in m.contents) {
      final json = part.toJson();
      if (json['type'] == 'text') buf.write(json['text']);
    }
    return buf.toString();
  }

  ChatMessage? _currentAssistant() {
    for (final m in messages.reversed) {
      if (m.role == ChatRole.assistant && m.streaming) return m;
    }
    return null;
  }

  void _appendAssistantText(String chunk) {
    final cur = _currentAssistant();
    if (cur == null) return;
    final idx = messages.indexOf(cur);
    messages[idx] = cur.copyWith(text: cur.text + chunk);
    _notify();
  }

  void _finishAssistant(
      {bool cancelled = false, bool failed = false}) {
    final cur = _currentAssistant();
    if (cur != null) {
      final idx = messages.indexOf(cur);
      var text = cur.text;
      if (cancelled) {
        text += text.isEmpty ? ' (stopped)' : '\n\n(stopped by user)';
      } else if (failed && text.isEmpty) {
        text = 'Run failed. Tap retry to try again.';
      }
      messages[idx] = cur.copyWith(text: text, streaming: false);
    }
    _notify();
  }

  void _completeToolMessage(String toolName, String resultText) {
    for (var i = messages.length - 1; i >= 0; i--) {
      final m = messages[i];
      if (m.role == ChatRole.tool && m.toolName == toolName) {
        final denied = resultText.startsWith('DENIED');
        final errored = resultText.startsWith('ERROR');
        messages[i] = m.copyWith(
          text: _toolResultPreview(resultText),
          isError: denied || errored,
        );
        break;
      }
    }
    _notify();
  }

  String _toolResultPreview(String s) {
    final oneLine = s.replaceAll('\n', ' ');
    return oneLine.length <= 300 ? oneLine : '${oneLine.substring(0, 300)}…';
  }

  void _notify() {
    notifyListeners();
  }

  @override
  void dispose() {
    stopIfRunning();
    _sub?.cancel();
    super.dispose();
  }
}
