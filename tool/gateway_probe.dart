import 'dart:convert';
import 'dart:io';

/// Early gateway probe: verifies streaming and tool calling against the
/// OpenAI-compatible gateway at 127.0.0.1:11436 (SSH tunnel).
///
/// Run from the machine where the tunnel lives:
///   dart run tool/gateway_probe.dart --base http://127.0.0.1:11436/v1 \
///       --model cyberbuddy-cpu --key-env CYBERBUDDY_KEY
///
/// The key is read from the ENVIRONMENT ONLY — it is never printed, logged,
/// or stored anywhere by this script.
Future<void> main(List<String> args) async {
  String opt(String name, String fallback) {
    final i = args.indexOf('--$name');
    return (i >= 0 && i + 1 < args.length) ? args[i + 1] : fallback;
  }

  final base = opt('base', 'http://127.0.0.1:11436/v1');
  final model = opt('model', 'cyberbuddy-cpu');
  final keyEnv = opt('key-env', 'CYBERBUDDY_KEY');
  final key = Platform.environment[keyEnv];

  if (key == null || key.isEmpty) {
    stderr.writeln('ERROR: set the API key in the environment variable '
        '$keyEnv first (never paste it into a file or terminal history).');
    exit(2);
  }

  final client = HttpClient();
  client.connectionTimeout = const Duration(seconds: 30);

  // ---------- 1. /models ----------
  stdout.writeln('[1] GET $base/models');
  try {
    final req = await client.getUrl(Uri.parse('$base/models'));
    req.headers.set('Authorization', 'Bearer $key');
    final resp = await req.close();
    final body = await resp.transform(utf8.decoder).join();
    stdout.writeln('    status=${resp.statusCode}, '
        '${body.length} bytes — models endpoint OK');
  } catch (e) {
    stdout.writeln('    FAILED: $e');
    stdout.writeln('    (Is the SSH tunnel running on port 11436?)');
  }

  // ---------- 2. streaming chat ----------
  stdout.writeln('[2] POST $base/chat/completions (stream=true)');
  try {
    final req = await client.postUrl(Uri.parse('$base/chat/completions'));
    req.headers.set('Authorization', 'Bearer $key');
    req.headers.set('Content-Type', 'application/json');
    req.add(utf8.encode(jsonEncode({
      'model': model,
      'stream': true,
      'messages': [
        {'role': 'user', 'content': 'Count from 1 to 5, one number at a time.'}
      ],
    })));
    final resp = await req.close();
    stdout.writeln('    status=${resp.statusCode}');
    var chunks = 0;
    await for (final line
        in resp.transform(utf8.decoder).transform(const LineSplitter())) {
      if (line.startsWith('data:')) chunks++;
    }
    stdout.writeln('    received $chunks SSE chunks — streaming OK');
  } catch (e) {
    stdout.writeln('    FAILED: $e');
  }

  // ---------- 3. tool calling ----------
  stdout.writeln('[3] POST $base/chat/completions (tools=echo_text)');
  try {
    final req = await client.postUrl(Uri.parse('$base/chat/completions'));
    req.headers.set('Authorization', 'Bearer $key');
    req.headers.set('Content-Type', 'application/json');
    req.add(utf8.encode(jsonEncode({
      'model': model,
      'stream': false,
      'messages': [
        {'role': 'user', 'content': 'Use the echo_text tool with text "ping".'}
      ],
      'tools': [
        {
          'type': 'function',
          'function': {
            'name': 'echo_text',
            'description': 'Echo the given text back.',
            'parameters': {
              'type': 'object',
              'properties': {'text': {'type': 'string'}},
              'required': ['text'],
            }
          }
        }
      ],
      'tool_choice': 'auto',
    })));
    final resp = await req.close();
    final body = await resp.transform(utf8.decoder).join();
    final sawTool = body.contains('"tool_calls"');
    stdout.writeln('    status=${resp.statusCode}, '
        'tool_calls in response: $sawTool — tool calling '
        '${sawTool ? "OK" : "NOT advertised"}');
  } catch (e) {
    stdout.writeln('    FAILED: $e');
  }

  client.close();
  stdout.writeln('\nProbe complete. No secrets were printed.');
}
