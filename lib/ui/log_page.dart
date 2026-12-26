import 'package:flutter/material.dart';
import 'package:provider/provider.dart';

import '../chat/chat_controller.dart';

/// Read-only activity log. Entries are redacted at write time — the API key
/// never reaches this screen even if a tool call tried to print it.
class LogPage extends StatelessWidget {
  const LogPage({super.key});

  @override
  Widget build(BuildContext context) {
    final log = context.read<ChatController>().log;
    final entries = log.entries().toList();

    return Scaffold(
      appBar: AppBar(title: const Text('Activity log')),
      body: entries.isEmpty
          ? const Center(child: Text('No activity yet.'))
          : ListView.separated(
              padding: const EdgeInsets.all(12),
              itemCount: entries.length,
              separatorBuilder: (_, __) => const Divider(height: 1),
              itemBuilder: (context, i) {
                final e = entries[i];
                final at = DateTime.parse(e['at'] as String);
                final level = e['level'] as String;
                return ListTile(
                  dense: true,
                  leading: Icon(_iconFor(level),
                      size: 18, color: _colorFor(context, level)),
                  title: Text(
                    e['message'] as String,
                    style: Theme.of(context).textTheme.bodySmall,
                  ),
                  subtitle: Text(
                    '${at.hour.toString().padLeft(2, '0')}:'
                    '${at.minute.toString().padLeft(2, '0')}:'
                    '${at.second.toString().padLeft(2, '0')} · $level',
                    style: Theme.of(context).textTheme.labelSmall,
                  ),
                );
              },
            ),
    );
  }

  IconData _iconFor(String level) => switch (level) {
        'tool' => Icons.build_circle_outlined,
        'security' => Icons.security,
        'warn' => Icons.warning_amber_outlined,
        'error' => Icons.error_outline,
        _ => Icons.info_outline,
      };

  Color? _colorFor(BuildContext context, String level) =>
      switch (level) {
        'security' => Theme.of(context).colorScheme.primary,
        'warn' => Colors.deepOrange,
        'error' => Theme.of(context).colorScheme.error,
        'tool' => Theme.of(context).colorScheme.tertiary,
        _ => null,
      };
}
