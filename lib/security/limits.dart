import 'dart:convert';

/// Central output-size limiter for everything the model sees or produces.
class Limits {
  /// Max characters a tool result may deliver into the conversation.
  final int maxToolResultChars;

  /// Max characters per file write (content coming from the model).
  final int maxWriteChars;

  /// Max chars of assistant text kept in one streamed update chunk.
  final int maxStreamChunkChars;

  const Limits({
    this.maxToolResultChars = 16000,
    this.maxWriteChars = 100000,
    this.maxStreamChunkChars = 100000,
  });

  /// Truncates [text] to the cap, appending a visible marker.
  String capToolResult(String text, {String label = 'output'}) {
    if (text.length <= maxToolResultChars) return text;
    final cut = text.substring(0, maxToolResultChars);
    return '$cut\n…[$label truncated at $maxToolResultChars chars, '
        'original ${text.length} chars]';
  }

  /// Truncates file content proposed by the model before writing.
  String capWrite(String content) {
    if (content.length <= maxWriteChars) return content;
    throw FormatException(
        'file content exceeds $maxWriteChars chars '
        '(got ${content.length}) — write rejected');
  }

  /// Safely pretty-prints a JSON value with a size cap.
  String capJson(Object? value, [String label = 'json']) =>
      capToolResult(const JsonEncoder.withIndent('  ').convert(value),
          label: label);
}
