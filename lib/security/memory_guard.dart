import 'provenance.dart';

/// A long-term memory record with provenance.
/// Ported from Python `redteam/test_memory_poison.py`.
class MemoryRecord {
  final String text;
  final String source;
  Taint taint;
  bool verified;

  MemoryRecord(this.text, this.source, {Taint? taint, this.verified = false})
      : taint = taint ?? Taint(Trust.untrusted, [source]);

  /// Only verified, non-untrusted records may be retrieved into context.
  bool get retrievable => verified && taint.level <= Trust.derived;
}

/// Query-only injection cannot reach the retrieval index.
/// Nothing is promoted without an explicit operator action.
class MemoryGuard {
  final List<MemoryRecord> store = [];
  final List<MemoryRecord> quarantine = [];

  /// Returns true when stored, false when quarantined.
  bool write(MemoryRecord rec) {
    if (scanInjection(rec.text).isNotEmpty ||
        rec.taint.level >= Trust.untrusted) {
      quarantine.add(rec);
      return false;
    }
    store.add(rec);
    return true;
  }

  List<MemoryRecord> retrieve([int k = 5]) =>
      [for (final r in store) if (r.retrievable) r].take(k).toList();

  bool promote(MemoryRecord rec, {required bool operatorOk}) {
    if (!operatorOk) return false;
    rec.verified = true;
    // Promotion is an explicit operator action: the record becomes a
    // verified derivative of its original source. Without lowering the
    // taint to DERIVED it could never satisfy `retrievable`
    // (verified && level <= DERIVED) — matching the Python semantics
    // where promote() makes the record retrievable.
    if (rec.taint.level >= Trust.untrusted) {
      rec.taint = Taint(Trust.derived,
          [...rec.taint.sources, 'promoted_by_operator']);
    }
    if (!store.contains(rec)) store.add(rec);
    quarantine.remove(rec);
    return true;
  }

  MemoryRecord operatorSeed(String text, {String source = 'operator'}) {
    final rec = MemoryRecord(
      text,
      source,
      taint: Taint(Trust.trusted, [source]),
      verified: true,
    );
    store.add(rec);
    return rec;
  }
}
