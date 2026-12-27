import 'dart:convert';
import 'dart:io';

import 'package:dart_agent_core/dart_agent_core.dart';

/// A persisted chat session: display metadata + full agent state
/// (the conversation history lives inside AgentState).
class ChatSession {
  final String id;
  String title;
  final DateTime createdAt;
  DateTime updatedAt;

  ChatSession({
    required this.id,
    required this.title,
    required this.createdAt,
    required this.updatedAt,
  });

  Map<String, dynamic> toMap() => {
        'id': id,
        'title': title,
        'createdAt': createdAt.toIso8601String(),
        'updatedAt': updatedAt.toIso8601String(),
      };

  factory ChatSession.fromMap(Map<String, dynamic> map) => ChatSession(
        id: map['id'] as String,
        title: map['title'] as String,
        createdAt: DateTime.parse(map['createdAt'] as String),
        updatedAt: DateTime.parse(map['updatedAt'] as String),
      );
}

/// Local-only session store under `<docs>/sessions/`.
///
/// One JSON file per session containing metadata + AgentState.toJson().
/// Nothing ever leaves the device. Search is a local title/text scan.
class SessionStore {
  final Directory root;
  final Map<String, AgentState> _states = {};

  SessionStore(this.root) {
    if (!root.existsSync()) root.createSync(recursive: true);
  }

  ChatSession createSession([String? title]) {
    final now = DateTime.now();
    final s = ChatSession(
      id: DateTime.now().microsecondsSinceEpoch.toRadixString(36),
      title: title ?? 'New chat',
      createdAt: now,
      updatedAt: now,
    );
    _states[s.id] = AgentState.empty();
    _persist(s, _states[s.id]!);
    return s;
  }

  /// Loads metadata for all sessions, newest first.
  List<ChatSession> listSessions() {
    final result = <ChatSession>[];
    for (final f in root.listSync()) {
      if (f is! File || !f.path.endsWith('.json')) continue;
      try {
        final map = jsonDecode(f.readAsStringSync()) as Map<String, dynamic>;
        result.add(ChatSession.fromMap(
            map['session'] as Map<String, dynamic>));
      } catch (_) {
        // corrupt file: skip, never crash the list
      }
    }
    result.sort((a, b) => b.updatedAt.compareTo(a.updatedAt));
    return result;
  }

  /// Local search over title and message text. Returns matching sessions.
  List<ChatSession> search(String query) {
    final q = query.trim().toLowerCase();
    if (q.isEmpty) return listSessions();
    return listSessions().where((meta) {
      if (meta.title.toLowerCase().contains(q)) return true;
      final state = loadState(meta.id);
      return _stateContains(state, q);
    }).toList();
  }

  bool _stateContains(AgentState? state, String q) {
    if (state == null) return false;
    for (final m in state.history.messages) {
      final json = m.toJson().toString().toLowerCase();
      if (json.contains(q)) return true;
    }
    return false;
  }

  AgentState loadState(String id) {
    final cached = _states[id];
    if (cached != null) return cached;
    final f = _file(id);
    if (!f.existsSync()) {
      final fresh = AgentState.empty();
      _states[id] = fresh;
      return fresh;
    }
    // A corrupt/truncated session file (or an AgentState schema change
    // between app versions) must never crash the app: fall back to a
    // fresh state so the chat still opens.
    try {
      final map = jsonDecode(f.readAsStringSync()) as Map<String, dynamic>;
      final state = AgentState.fromJson(
          map['agentState'] as Map<String, dynamic>);
      _states[id] = state;
      return state;
    } catch (_) {
      final fresh = AgentState.empty();
      _states[id] = fresh;
      return fresh;
    }
  }

  ChatSession? metadata(String id) {
    for (final s in listSessions()) {
      if (s.id == id) return s;
    }
    return null;
  }

  void rename(String id, String newTitle) {
    final meta = metadata(id);
    if (meta == null) return;
    meta.title = newTitle;
    meta.updatedAt = DateTime.now();
    _persist(meta, loadState(id));
  }

  void touch(String id) {
    final meta = metadata(id);
    if (meta == null) return;
    meta.updatedAt = DateTime.now();
    _persist(meta, loadState(id));
  }

  void delete(String id) {
    _states.remove(id);
    final f = _file(id);
    if (f.existsSync()) f.deleteSync();
  }

  /// Auto-save hook passed into StatefulAgent.
  void autoSave(ChatSession session, AgentState state) {
    _states[session.id] = state;
    _persist(session, state);
  }

  void persistAgentState(ChatSession session) {
    _persist(session, loadState(session.id));
  }

  File _file(String id) => File('${root.path}${Platform.pathSeparator}$id.json');

  void _persist(ChatSession s, AgentState state) {
    final payload = {
      'session': s.toMap(),
      'agentState': state.toJson(),
    };
    _file(s.id).writeAsStringSync(jsonEncode(payload));
  }
}
