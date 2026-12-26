import 'package:flutter/material.dart';

import '../agent/approval.dart';

/// The approval dialog shown for write_file / delete_file / http_post.
///
/// Displays the EXACT arguments verbatim. Approve/Deny only — no editing,
/// so what the user approves is exactly what runs.
class ApprovalDialog extends StatelessWidget {
  final ApprovalRequest request;
  final void Function(bool approved) onDecision;

  const ApprovalDialog({
    super.key,
    required this.request,
    required this.onDecision,
  });

  @override
  Widget build(BuildContext context) {
    final scheme = Theme.of(context).colorScheme;
    return AlertDialog(
      title: Row(
        children: [
          Icon(Icons.gpp_maybe_outlined, color: scheme.primary),
          const SizedBox(width: 8),
          const Text('Approve tool call'),
        ],
      ),
      content: SingleChildScrollView(
        child: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text(
              'The agent wants to run "${request.tool}". '
              'These are the exact parameters it will use:',
              style: Theme.of(context).textTheme.bodyMedium,
            ),
            const SizedBox(height: 12),
            Container(
              width: double.infinity,
              padding: const EdgeInsets.all(10),
              decoration: BoxDecoration(
                color: scheme.surfaceContainerHighest,
                borderRadius: BorderRadius.circular(10),
              ),
              child: SelectableText(
                request.summaryLines.join('\n'),
                style: Theme.of(context).textTheme.bodySmall?.copyWith(
                      fontFamily: 'monospace',
                    ),
              ),
            ),
            const SizedBox(height: 8),
            if (request.risk.isNotEmpty)
              Text('Risk: ${request.risk}',
                  style: Theme.of(context).textTheme.bodySmall),
            if (request.taintSummary.isNotEmpty)
              Text('Data provenance: ${request.taintSummary}',
                  style: Theme.of(context).textTheme.bodySmall?.copyWith(
                        color: scheme.error,
                      )),
            if (request.containment.isNotEmpty)
              Text('Governance: ${request.containment}',
                  style: Theme.of(context).textTheme.bodySmall?.copyWith(
                        color: scheme.error,
                      )),
            const SizedBox(height: 8),
            Text(
              'You can inspect the full JSON in the chat transcript.',
              style: Theme.of(context).textTheme.bodySmall,
            ),
          ],
        ),
      ),
      actions: [
        TextButton(
          onPressed: () => onDecision(false),
          child: const Text('Deny'),
        ),
        FilledButton(
          onPressed: () => onDecision(true),
          child: const Text('Approve'),
        ),
      ],
    );
  }
}
