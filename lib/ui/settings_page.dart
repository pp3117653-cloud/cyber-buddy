import 'package:flutter/material.dart';
import 'package:provider/provider.dart';

import '../chat/chat_controller.dart';
import '../core/settings.dart';

/// Settings page: URL, key, model, timeout, max steps, allowed domains,
/// connection test, theme toggle.
///
/// The API key field is obscured; the key is saved to secure storage and is
/// never displayed again after leaving the field (placeholder shows only).
class SettingsPage extends StatefulWidget {
  const SettingsPage({super.key});

  @override
  State<SettingsPage> createState() => _SettingsPageState();
}

class _SettingsPageState extends State<SettingsPage> {
  late final TextEditingController _url;
  late final TextEditingController _model;
  late final TextEditingController _key;
  late final TextEditingController _domains;
  late int _timeout;
  late int _maxSteps;
  late bool _dark;
  String _testResult = '';
  bool _testing = false;
  bool _keyDirty = false;

  @override
  void initState() {
    super.initState();
    final s = context.read<ChatController>().settings;
    _url = TextEditingController(text: s.baseUrl);
    _model = TextEditingController(text: s.model);
    _key = TextEditingController();
    _domains = TextEditingController(text: s.allowedDomains.join(', '));
    _timeout = s.timeoutSeconds;
    _maxSteps = s.maxSteps;
    _dark = s.darkMode;
  }

  @override
  void dispose() {
    _url.dispose();
    _model.dispose();
    _key.dispose();
    _domains.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(title: const Text('Settings')),
      body: ListView(
        padding: const EdgeInsets.all(16),
        children: [
          Text('Gateway', style: Theme.of(context).textTheme.titleMedium),
          const SizedBox(height: 8),
          TextField(
            controller: _url,
            decoration: const InputDecoration(
              labelText: 'Base URL',
              helperText: 'e.g. http://127.0.0.1:11436/v1 via SSH tunnel',
            ),
          ),
          const SizedBox(height: 12),
          TextField(
            controller: _key,
            obscureText: true,
            autofillHints: const [],
            decoration: const InputDecoration(
              labelText: 'API key',
              helperText:
                  'Stored in the Android Keystore. Never shown in logs.',
            ),
            onChanged: (_) => _keyDirty = true,
          ),
          const SizedBox(height: 12),
          TextField(
            controller: _model,
            decoration: const InputDecoration(labelText: 'Model'),
          ),
          const SizedBox(height: 12),
          Row(
            children: [
              Expanded(
                child: DropdownButtonFormField<int>(
                  initialValue: _timeout,
                  decoration:
                      const InputDecoration(labelText: 'Timeout (seconds)'),
                  items: [60, 120, 180, 300, 600]
                      .map((v) => DropdownMenuItem(
                          value: v, child: Text('$v s')))
                      .toList(),
                  onChanged: (v) => setState(() => _timeout = v ?? 300),
                ),
              ),
              const SizedBox(width: 12),
              Expanded(
                child: DropdownButtonFormField<int>(
                  initialValue: _maxSteps,
                  decoration: const InputDecoration(
                      labelText: 'Max agent steps'),
                  items: [4, 6, 8, 12, 16, 24]
                      .map((v) =>
                          DropdownMenuItem(value: v, child: Text('$v')))
                      .toList(),
                  onChanged: (v) => setState(() => _maxSteps = v ?? 8),
                ),
              ),
            ],
          ),
          const SizedBox(height: 16),
          FilledButton.tonalIcon(
            icon: _testing
                ? const SizedBox(
                    width: 16,
                    height: 16,
                    child: CircularProgressIndicator(strokeWidth: 2))
                : const Icon(Icons.network_check),
            label: const Text('Test connection'),
            onPressed: _testing ? null : _runTest,
          ),
          if (_testResult.isNotEmpty) ...[
            const SizedBox(height: 8),
            Text(_testResult, style: Theme.of(context).textTheme.bodySmall),
          ],
          const Divider(height: 32),
          Text('Network tools',
              style: Theme.of(context).textTheme.titleMedium),
          const SizedBox(height: 8),
          TextField(
            controller: _domains,
            decoration: const InputDecoration(
              labelText: 'Allowed domains',
              helperText:
                  'Comma-separated, e.g. example.com, docs.example.org. '
                  'Empty list = network tools refuse all requests.',
            ),
          ),
          const Divider(height: 32),
          SwitchListTile(
            title: const Text('Dark theme'),
            subtitle: const Text('Follow app setting instead of system'),
            value: _dark,
            onChanged: (v) => setState(() => _dark = v),
          ),
          const SizedBox(height: 8),
          Text(
            'Privacy: chats and files stay on this device. No telemetry, '
            'no cloud backup.',
            style: Theme.of(context).textTheme.bodySmall,
          ),
          const SizedBox(height: 20),
          FilledButton.icon(
            icon: const Icon(Icons.save),
            label: const Text('Save settings'),
            onPressed: _save,
          ),
        ],
      ),
    );
  }

  Future<void> _runTest() async {
    setState(() {
      _testing = true;
      _testResult = 'Testing…';
    });
    final controller = context.read<ChatController>();
    // Test with the CURRENT fields (not yet saved).
    final probe = controller.settings.copyWith(
      baseUrl: _url.text.trim(),
      model: _model.text.trim(),
      apiKey: _keyDirty && _key.text.isNotEmpty
          ? _key.text
          : await controller.settingsStore.readApiKey() ?? '',
    );
    final tmp = ChatController(
      settingsStore: controller.settingsStore,
      sessionStore: controller.sessionStore,
      docsDir: controller.docsDir,
      log: controller.log,
      settings: probe,
    );
    final result = await tmp.testConnection();
    tmp.dispose();
    setState(() {
      _testing = false;
      _testResult = result;
    });
  }

  Future<void> _save() async {
    final controller = context.read<ChatController>();
    final keyForSave = _keyDirty
        ? _key.text
        : await controller.settingsStore.readApiKey() ?? '';
    final domains = _domains.text
        .split(',')
        .map((e) => e.trim())
        .where((e) => e.isNotEmpty)
        .toList();

    final s = AppSettings(
      baseUrl: _url.text.trim(),
      model: _model.text.trim(),
      timeoutSeconds: _timeout,
      maxSteps: _maxSteps,
      allowedDomains: domains,
      darkMode: _dark,
      apiKey: keyForSave,
    );
    await controller.saveSettings(s);
    // Clear the key field so it is never lingered on screen.
    _key.clear();
    _keyDirty = false;
    if (mounted) {
      ScaffoldMessenger.of(context).showSnackBar(
        const SnackBar(content: Text('Settings saved (key in secure storage)')),
      );
    }
  }
}
