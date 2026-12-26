import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:provider/provider.dart';

import '../agent/approval.dart';
import '../chat/chat_controller.dart';
import '../chat/chat_models.dart';
import 'approval_dialog.dart';

/// Chat transcript + composer with stop / retry / copy.
class ChatPage extends StatelessWidget {
  const ChatPage({super.key});

  @override
  Widget build(BuildContext context) {
    final controller = context.watch<ChatController>();
    final session = controller.session;

    // Show approval dialog when a request is pending.
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (controller.pendingApproval != null && mounted(context)) {
        _maybeShowApproval(context, controller);
      }
    });

    return Scaffold(
      appBar: AppBar(
        title: Text(session?.title ?? 'Chat'),
        actions: [
          if (controller.status == RunStatus.running ||
              controller.status == RunStatus.awaitingApproval)
            IconButton(
              tooltip: 'Stop',
              icon: const Icon(Icons.stop_circle_outlined),
              onPressed: () => context.read<ChatController>().stopIfRunning(),
            ),
          IconButton(
            tooltip: 'Retry last turn',
            icon: const Icon(Icons.refresh),
            onPressed: controller.status == RunStatus.running
                ? null
                : () => context.read<ChatController>().retry(),
          ),
        ],
      ),
      body: Column(
        children: [
          if (controller.lastError != null)
            _ErrorBanner(text: controller.lastError!),
          Expanded(
            child: controller.messages.isEmpty
                ? const _EmptyState()
                : ListView.builder(
                    reverse: true,
                    padding: const EdgeInsets.symmetric(
                        horizontal: 12, vertical: 10),
                    itemCount: controller.messages.length,
                    itemBuilder: (context, i) {
                      // reversed list: newest first
                      final m =
                          controller.messages[controller.messages.length - 1 - i];
                      return _MessageBubble(
                          message: m, controller: controller);
                    },
                  ),
          ),
          if (controller.status == RunStatus.awaitingApproval &&
              controller.pendingApproval != null)
            _ApprovalPendingBar(request: controller.pendingApproval!),
          _Composer(controller: controller),
        ],
      ),
    );
  }

  bool mounted(BuildContext context) => context.mounted;

  void _maybeShowApproval(BuildContext context, ChatController controller) {
    final request = controller.pendingApproval!;
    showDialog<void>(
      context: context,
      barrierDismissible: false,
      builder: (dialogContext) => ApprovalDialog(
        request: request,
        onDecision: (approved) {
          Navigator.of(dialogContext).pop();
          controller.resolveApproval(approved);
        },
      ),
    );
  }
}

class _Composer extends StatefulWidget {
  final ChatController controller;
  const _Composer({required this.controller});

  @override
  State<_Composer> createState() => _ComposerState();
}

class _ComposerState extends State<_Composer> {
  final _ctrl = TextEditingController();

  @override
  Widget build(BuildContext context) {
    final running = widget.controller.status == RunStatus.running ||
        widget.controller.status == RunStatus.awaitingApproval;
    return SafeArea(
      top: false,
      child: Padding(
        padding: const EdgeInsets.fromLTRB(12, 4, 12, 10),
        child: Row(
          children: [
            Expanded(
              child: TextField(
                controller: _ctrl,
                minLines: 1,
                maxLines: 5,
                enabled: !running,
                decoration: const InputDecoration(
                  hintText: 'Message Cyber Buddy…',
                ),
                onSubmitted: running
                    ? null
                    : (v) => _send(widget.controller, v),
              ),
            ),
            const SizedBox(width: 8),
            running
                ? IconButton.filledTonal(
                    tooltip: 'Stop',
                    icon: const Icon(Icons.stop),
                    onPressed: () =>
                        widget.controller.stopIfRunning(),
                  )
                : IconButton.filled(
                    tooltip: 'Send',
                    icon: const Icon(Icons.send),
                    onPressed: () => _send(widget.controller, _ctrl.text),
                  ),
          ],
        ),
      ),
    );
  }

  void _send(ChatController c, String text) {
    if (text.trim().isEmpty) return;
    _ctrl.clear();
    c.send(text);
  }
}

class _MessageBubble extends StatelessWidget {
  final ChatMessage message;
  final ChatController controller;
  const _MessageBubble({required this.message, required this.controller});

  @override
  Widget build(BuildContext context) {
    final scheme = Theme.of(context).colorScheme;
    final isUser = message.role == ChatRole.user;

    if (message.role == ChatRole.tool) {
      return _ToolCard(message: message);
    }

    return Align(
      alignment: isUser ? Alignment.centerRight : Alignment.centerLeft,
      child: ConstrainedBox(
        constraints: BoxConstraints(
            maxWidth: MediaQuery.of(context).size.width * 0.85),
        child: Card(
          color: isUser ? scheme.primaryContainer : scheme.surface,
          margin: const EdgeInsets.symmetric(vertical: 4),
          shape: RoundedRectangleBorder(
            borderRadius: BorderRadius.only(
              topLeft: const Radius.circular(16),
              topRight: const Radius.circular(16),
              bottomLeft: Radius.circular(isUser ? 16 : 4),
              bottomRight: Radius.circular(isUser ? 4 : 16),
            ),
          ),
          child: Padding(
            padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 10),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                SelectableText(
                  message.text.isEmpty && message.streaming
                      ? '…'
                      : message.text,
                  style: Theme.of(context).textTheme.bodyLarge,
                ),
                const SizedBox(height: 4),
                Row(
                  mainAxisSize: MainAxisSize.min,
                  children: [
                    if (message.streaming)
                      SizedBox(
                        width: 12,
                        height: 12,
                        child: CircularProgressIndicator(
                            strokeWidth: 2, color: scheme.primary),
                      )
                    else
                      IconButton(
                        visualDensity: VisualDensity.compact,
                        tooltip: 'Copy',
                        icon: const Icon(Icons.copy, size: 16),
                        onPressed: () async {
                          await ClipboardSet.copy(message.text);
                          if (context.mounted) {
                            ScaffoldMessenger.of(context).showSnackBar(
                              const SnackBar(
                                  content: Text('Copied to clipboard')),
                            );
                          }
                        },
                      ),
                  ],
                ),
              ],
            ),
          ),
        ),
      ),
    );
  }
}

class _ToolCard extends StatelessWidget {
  final ChatMessage message;
  const _ToolCard({required this.message});

  @override
  Widget build(BuildContext context) {
    final scheme = Theme.of(context).colorScheme;
    final isError = message.isError;
    final running = message.text == 'running…';
    return Card(
      margin: const EdgeInsets.symmetric(vertical: 4),
      color: isError
          ? scheme.errorContainer.withValues(alpha: 0.35)
          : scheme.surfaceContainerHighest.withValues(alpha: 0.5),
      child: Padding(
        padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 8),
        child: Row(
          children: [
            Icon(
              running
                  ? Icons.hourglass_top
                  : isError
                      ? Icons.gpp_bad_outlined
                      : Icons.build_circle_outlined,
              size: 18,
              color: isError ? scheme.error : scheme.primary,
            ),
            const SizedBox(width: 8),
            Expanded(
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Text('tool: ${message.toolName ?? '?'}',
                      style: Theme.of(context).textTheme.labelLarge),
                  if (message.argsJson != null &&
                      message.argsJson!.isNotEmpty)
                    Text(
                      _short(message.argsJson!),
                      maxLines: 2,
                      overflow: TextOverflow.ellipsis,
                      style: Theme.of(context).textTheme.bodySmall,
                    ),
                  Text(
                    message.text,
                    maxLines: 3,
                    overflow: TextOverflow.ellipsis,
                    style: Theme.of(context).textTheme.bodySmall?.copyWith(
                          color: isError ? scheme.error : scheme.onSurface,
                        ),
                  ),
                ],
              ),
            ),
          ],
        ),
      ),
    );
  }

  String _short(String s) =>
      s.length <= 120 ? s : '${s.substring(0, 120)}…';
}

class _ErrorBanner extends StatelessWidget {
  final String text;
  const _ErrorBanner({required this.text});

  @override
  Widget build(BuildContext context) {
    final scheme = Theme.of(context).colorScheme;
    return Container(
      width: double.infinity,
      color: scheme.errorContainer,
      padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 8),
      child: Row(
        children: [
          Icon(Icons.error_outline, color: scheme.onErrorContainer, size: 18),
          const SizedBox(width: 8),
          Expanded(
            child: Text(
              text,
              style: TextStyle(color: scheme.onErrorContainer, fontSize: 13),
            ),
          ),
        ],
      ),
    );
  }
}

class _ApprovalPendingBar extends StatelessWidget {
  final ApprovalRequest request;
  const _ApprovalPendingBar({required this.request});

  @override
  Widget build(BuildContext context) {
    return Container(
      width: double.infinity,
      color: Theme.of(context).colorScheme.tertiaryContainer,
      padding: const EdgeInsets.all(10),
      child: Text(
        'Waiting for your approval: ${request.tool}',
        style: Theme.of(context).textTheme.bodyMedium,
        textAlign: TextAlign.center,
      ),
    );
  }
}

class _EmptyState extends StatelessWidget {
  const _EmptyState();

  @override
  Widget build(BuildContext context) {
    return Center(
      child: Padding(
        padding: const EdgeInsets.all(24),
        child: Column(
          mainAxisSize: MainAxisSize.min,
          children: [
            Icon(Icons.shield_outlined,
                size: 48, color: Theme.of(context).colorScheme.primary),
            const SizedBox(height: 12),
            Text('Your agent runs on this phone',
                style: Theme.of(context).textTheme.titleMedium),
            const SizedBox(height: 6),
            Text(
              'Files stay in a sandboxed workspace. Web access is '
              'allowlist-only. Destructive actions ask you first.',
              textAlign: TextAlign.center,
              style: Theme.of(context).textTheme.bodySmall,
            ),
          ],
        ),
      ),
    );
  }
}

/// Clipboard helper isolated for tests.
class ClipboardSet {
  static Future<void> copy(String text) async {
    await Clipboard.setData(ClipboardData(text: text));
  }
}
