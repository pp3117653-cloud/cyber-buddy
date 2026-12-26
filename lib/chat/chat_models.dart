/// UI-facing chat message model.
enum ChatRole { user, assistant, tool, system }

/// One entry in the chat transcript shown on screen.
class ChatMessage {
  final String id;
  final ChatRole role;
  final String text;

  /// For tool messages: name of the tool.
  final String? toolName;

  /// Exact JSON args string for tool messages (shown in approval dialogs).
  final String? argsJson;

  /// True when a tool result was an error / denial.
  final bool isError;

  /// True while the assistant message is still streaming.
  final bool streaming;

  final DateTime at;

  ChatMessage({
    required this.id,
    required this.role,
    required this.text,
    this.toolName,
    this.argsJson,
    this.isError = false,
    this.streaming = false,
    DateTime? at,
  }) : at = at ?? DateTime.now();

  ChatMessage copyWith({
    String? text,
    bool? streaming,
    bool? isError,
  }) =>
      ChatMessage(
        id: id,
        role: role,
        text: text ?? this.text,
        toolName: toolName,
        argsJson: argsJson,
        isError: isError ?? this.isError,
        streaming: streaming ?? this.streaming,
        at: at,
      );
}

/// Status of the chat controller for the current session.
enum RunStatus { idle, running, awaitingApproval, cancelled, failed }
