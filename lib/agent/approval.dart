import 'dart:async';

/// What the UI must show and ask the user to approve.
class ApprovalRequest {
  /// Risk rating of the requested tool (see security/risk.dart).
  /// Shown in the dialog; high/critical always require the human.
  final String risk;

  /// Provenance of the data that parameterized this call, when known
  /// (e.g. 'tainted: web:example.com, injection:...'). Empty for
  /// purely user-directed calls.
  final String taintSummary;

  /// Governance containment level that escalated this call, if any.
  final String containment;

  /// Tool asking for approval: write_file / delete_file / http_post.
  final String tool;

  /// Exact arguments the tool will run with (verbatim, not paraphrased).
  final Map<String, dynamic> args;

  /// Short human summary lines (already redacted for logging).
  final List<String> summaryLines;

  const ApprovalRequest({
    required this.tool,
    required this.args,
    required this.summaryLines,
    this.risk = 'high',
    this.taintSummary = '',
    this.containment = '',
  });
}

/// User's decision.
enum ApprovalVerdict { approved, denied }

/// The gate every side-effecting tool must pass through.
///
/// IMPORTANT: approval is never a tool argument. Tools obtain the gate via
/// a closure captured at registry construction time, so the model cannot
/// influence, skip, or fake approval by passing extra JSON fields.
abstract class ApprovalGate {
  Future<ApprovalVerdict> request(ApprovalRequest request);
}

/// Gate implementation wired to the chat UI. The UI sets [responder] to a
/// function that shows the dialog and completes with the verdict. If no UI
/// is attached (headless/test) or the responder times out, the request is
/// DENIED — fail closed.
class UiApprovalGate implements ApprovalGate {
  final Future<ApprovalVerdict> Function(ApprovalRequest request)? responder;
  final Duration timeout;

  UiApprovalGate({this.responder, this.timeout = const Duration(minutes: 5)});

  @override
  Future<ApprovalVerdict> request(ApprovalRequest request) async {
    final responder = this.responder;
    if (responder == null) return ApprovalVerdict.denied;
    try {
      return await responder(request).timeout(timeout);
    } on TimeoutException {
      return ApprovalVerdict.denied;
    } catch (_) {
      return ApprovalVerdict.denied;
    }
  }
}

/// Always-deny gate for tests and for "safe mode" runs.
class DenyAllGate implements ApprovalGate {
  const DenyAllGate();
  @override
  Future<ApprovalVerdict> request(ApprovalRequest request) async =>
      ApprovalVerdict.denied;
}
