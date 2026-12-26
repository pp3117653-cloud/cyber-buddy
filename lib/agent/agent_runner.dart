import 'dart:async';

import 'package:dart_agent_core/dart_agent_core.dart';
import 'package:dio/dio.dart';
import 'package:flutter/foundation.dart';

/// Events the runner emits to the chat UI (fully sanitized — no secrets).
enum RunnerEventKind {
  streamText,
  thought,
  toolCallRequested,
  toolCallResult,
  runFinished,
  runFailed,
  runCancelled,
}

class RunnerEvent {
  final RunnerEventKind kind;
  final String text;
  final String? toolName;
  final String? toolArgsJson;
  final String? callId;
  final Object? error;

  const RunnerEvent({
    required this.kind,
    required this.text,
    this.toolName,
    this.toolArgsJson,
    this.callId,
    this.error,
  });
}

/// Wraps dart_agent_core's StatefulAgent and adapts its StreamingEvents to
/// UI events. Enforces:
///  * per-run step cap (maxTurns passed to runStream),
///  * cancellation via dio CancelToken (Stop button),
///  * output-size caps are applied inside tools; stream chunks capped here.
class AgentRunner {
  final int maxStepsDefault;
  final int maxStreamChunkChars;

  AgentRunner({
    this.maxStepsDefault = 8,
    this.maxStreamChunkChars = 100000,
  });

  /// Runs one agent turn to completion, streaming [RunnerEvent]s.
  /// Returns normally when finished; throws on hard failure.
  Stream<RunnerEvent> runTurn(
    StatefulAgent agent,
    String userText, {
    required CancelToken cancelToken,
    int? maxSteps,
  }) async* {
    final effective = maxSteps ?? maxStepsDefault;
    final stream = agent.runStream(
      [UserMessage.text(userText)],
      cancelToken: cancelToken,
      maxTurns: effective,
    );

    try {
      await for (final event in stream) {
        switch (event.eventType) {
          case StreamingEventType.modelChunkMessage:
            final chunk = event.data as ModelMessage;
            final text = chunk.textOutput ?? '';
            if (text.isNotEmpty) {
              yield RunnerEvent(
                kind: RunnerEventKind.streamText,
                text: text.length > maxStreamChunkChars
                    ? text.substring(0, maxStreamChunkChars)
                    : text,
              );
            }
            if (chunk.thought != null && chunk.thought!.isNotEmpty) {
              yield RunnerEvent(
                kind: RunnerEventKind.thought,
                text: chunk.thought!,
              );
            }
            break;

          case StreamingEventType.functionCallRequest:
            // Data is the List<FunctionCall> the model asked for.
            final calls = _asCallList(event.data);
            for (final call in calls) {
              yield RunnerEvent(
                kind: RunnerEventKind.toolCallRequested,
                text: call.name,
                toolName: call.name,
                toolArgsJson: call.arguments,
                callId: call.id,
              );
            }
            break;

          case StreamingEventType.functionCallResult:
            final result = event.data;
            final name = _resultField(result, 'name') ?? 'tool';
            final isError = _resultFlag(result, 'isError');
            final contentText = _resultContentText(result);
            yield RunnerEvent(
              kind: RunnerEventKind.toolCallResult,
              text: contentText,
              toolName: name,
              callId: _resultField(result, 'id'),
            );
            debugPrint('tool $name ${isError ? 'ERROR' : 'ok'}');
            break;

          case StreamingEventType.beforeCallModel:
          case StreamingEventType.modelRetrying:
          case StreamingEventType.fullModelMessage:
            // Not surfaced to the chat UI.
            break;
        }
      }
      yield const RunnerEvent(
          kind: RunnerEventKind.runFinished, text: '');
    } on AgentException catch (e) {
      if (e.code == AgentExceptionCode.cancelled) {
        yield const RunnerEvent(kind: RunnerEventKind.runCancelled, text: '');
      } else {
        yield RunnerEvent(
            kind: RunnerEventKind.runFailed,
            text: '',
            error: e);
      }
      rethrow;
    } catch (e) {
      yield RunnerEvent(kind: RunnerEventKind.runFailed, text: '', error: e);
      rethrow;
    }
  }

  List<FunctionCall> _asCallList(Object? data) {
    if (data is List) {
      return data.whereType<FunctionCall>().toList();
    }
    if (data is FunctionCall) return [data];
    return const [];
  }

  String? _resultField(Object? result, String field) {
    try {
      // ExecutionToolResult exposes `id` and `name` as fields.
      // Use dynamic access to stay resilient to exact type identity.
      if (result == null) return null;
      final value = (result as dynamic).toJson()[field];
      return value?.toString();
    } catch (_) {
      return null;
    }
  }

  bool _resultFlag(Object? result, String field) {
    try {
      return ((result as dynamic).toJson()[field] as bool?) ?? false;
    } catch (_) {
      return false;
    }
  }

  String _resultContentText(Object? result) {
    try {
      final json = (result as dynamic).toJson() as Map<String, dynamic>;
      final content = json['content'];
      if (content is List) {
        final texts = <String>[];
        for (final part in content) {
          if (part is Map && part['type'] == 'text') {
            texts.add(part['text']?.toString() ?? '');
          }
        }
        return texts.join('\n');
      }
      return '';
    } catch (_) {
      return '';
    }
  }
}
