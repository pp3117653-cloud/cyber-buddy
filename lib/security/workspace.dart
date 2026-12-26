import 'dart:io';

/// Security exception raised when a path or URL fails validation.
class SecurityError implements Exception {
  final String message;
  SecurityError(this.message);
  @override
  String toString() => 'SecurityError: $message';
}

/// Result of a workspace path resolution.
class ResolvedPath {
  /// Absolute, canonical path inside the workspace.
  final String absolutePath;

  /// Path as shown to the user and the model (relative to workspace root).
  final String displayPath;

  const ResolvedPath(this.absolutePath, this.displayPath);
}

/// Filesystem sandbox for all file tools.
///
/// Rules enforced:
///  * every path is resolved against a single [root] directory;
///  * absolute paths and `..` segments are rejected;
///  * symlinked components anywhere inside the candidate path are rejected
///    (prevents symlink escape);
///  * the final canonical path must stay inside the canonical root.
class Workspace {
  final Directory root;
  final String _canonicalRoot;

  Workspace._(this.root, this._canonicalRoot);

  /// Creates a workspace rooted at [rootPath], creating it if needed.
  /// The root itself is canonicalized once (it must not contain symlinks).
  factory Workspace.open(String rootPath) {
    final dir = Directory(rootPath);
    if (!dir.existsSync()) {
      dir.createSync(recursive: true);
    }
    final canonical = dir.resolveSymbolicLinksSync();
    return Workspace._(dir, canonical);
  }

  String get canonicalRoot => _canonicalRoot;

  /// Validates [requested] (workspace-relative) and returns the resolved path.
  ///
  /// Throws [SecurityError] on any violation.
  ResolvedPath resolve(String requested) {
    if (requested.trim().isEmpty) {
      throw SecurityError('empty path');
    }
    // Normalize separators; Windows-style separators are just characters on
    // Android but we treat them uniformly anyway.
    final normalized = requested.replaceAll('\\', '/');

    // Absolute paths (POSIX root or drive letters) are never accepted.
    if (normalized.startsWith('/') ||
        RegExp(r'^[A-Za-z]:').hasMatch(normalized)) {
      throw SecurityError('absolute paths are not allowed');
    }

    final segments = <String>[];
    for (final raw in normalized.split('/')) {
      if (raw.isEmpty || raw == '.') continue;
      if (raw == '..') {
        throw SecurityError('path traversal (..) is not allowed');
      }
      if (raw.length >= 255) {
        throw SecurityError('path component too long');
      }
      segments.add(raw);
    }
    if (segments.isEmpty) {
      throw SecurityError('path resolves to the workspace root itself');
    }

    final candidate = <String>[_canonicalRoot, ...segments].join(Platform.pathSeparator);

    // Walk the candidate from the root: every existing component must be a
    // real file/dir, never a symlink. Non-existent trailing components are
    // fine (creation case) as long as no existing prefix is a symlink.
    var checked = _canonicalRoot;
    for (final seg in segments) {
      checked = checked.isEmpty ? seg : '$checked${Platform.pathSeparator}$seg';
      final type = FileSystemEntity.typeSync(checked, followLinks: false);
      if (type == FileSystemEntityType.notFound) {
        // Nothing exists at or below this point; remaining segments cannot
        // be symlinks because creation via File/Directory does not follow
        // symlinks for intermediate components created by us... it does
        // follow them, so also re-verify at the end via canonical compare.
        break;
      }
      if (type == FileSystemEntityType.link) {
        throw SecurityError('symlinks are not allowed inside the workspace');
      }
    }

    // Final canonical containment check for the deepest existing ancestor.
    final deepestExisting = _deepestExistingPath(candidate);
    final canonicalDeepest = File(deepestExisting).resolveSymbolicLinksSync();
    if (!_isInside(canonicalDeepest, _canonicalRoot)) {
      throw SecurityError('resolved path escapes the workspace');
    }

    final display = segments.join('/');
    return ResolvedPath(candidate, display);
  }

  /// Returns the deepest ancestor of [path] that exists on disk.
  String _deepestExistingPath(String path) {
    var current = path;
    while (FileSystemEntity.typeSync(current, followLinks: false) ==
        FileSystemEntityType.notFound) {
      final idx = current.lastIndexOf(Platform.pathSeparator);
      if (idx <= 0) return Platform.pathSeparator;
      current = current.substring(0, idx);
    }
    return current;
  }

  /// True when [canonicalChild] equals [canonicalRoot] or is beneath it.
  bool _isInside(String canonicalChild, String canonicalRoot) {
    if (canonicalChild == canonicalRoot) return true;
    if (canonicalChild.length <= canonicalRoot.length) return false;
    final prefix = canonicalChild.substring(0, canonicalRoot.length);
    if (prefix != canonicalRoot) return false;
    return canonicalChild[canonicalRoot.length] == Platform.pathSeparator ||
        (canonicalRoot.endsWith(Platform.pathSeparator));
  }

  // ---- file operations (all go through resolve) ----

  String readFile(String requested) {
    final p = resolve(requested);
    final f = File(p.absolutePath);
    if (!f.existsSync()) {
      throw SecurityError('file not found: ${p.displayPath}');
    }
    return f.readAsStringSync();
  }

  void writeFile(String requested, String content) {
    final p = resolve(requested);
    // Re-verify just before writing (TOCTOU hardening).
    final type = FileSystemEntity.typeSync(p.absolutePath, followLinks: false);
    if (type == FileSystemEntityType.link) {
      throw SecurityError('symlinks are not allowed inside the workspace');
    }
    // Create missing parent directories (path already validated).
    final parent = Directory(File(p.absolutePath).parent.path);
    if (!parent.existsSync()) parent.createSync(recursive: true);
    File(p.absolutePath).writeAsStringSync(content);
  }

  void deleteFile(String requested) {
    final p = resolve(requested);
    final type = FileSystemEntity.typeSync(p.absolutePath, followLinks: false);
    if (type == FileSystemEntityType.notFound) {
      throw SecurityError('file not found: ${p.displayPath}');
    }
    if (type == FileSystemEntityType.directory) {
      Directory(p.absolutePath).deleteSync(recursive: true);
      return;
    }
    File(p.absolutePath).deleteSync();
  }

  /// Lists [requested] directory; returns display paths relative to root.
  List<String> listDir(String requested) {
    final p = requested.trim().isEmpty
        ? ResolvedPath(_canonicalRoot, '')
        : resolve(requested);
    final type = FileSystemEntity.typeSync(p.absolutePath, followLinks: false);
    if (type == FileSystemEntityType.notFound) {
      throw SecurityError('directory not found: ${p.displayPath}');
    }
    if (type == FileSystemEntityType.file) {
      throw SecurityError('not a directory: ${p.displayPath}');
    }
    // Entries are shown relative to the LISTED directory.
    final base = p.absolutePath.endsWith(Platform.pathSeparator)
        ? p.absolutePath
        : p.absolutePath + Platform.pathSeparator;
    final entries = <String>[];
    for (final entity in Directory(p.absolutePath).listSync(followLinks: false)) {
      final abs = entity.path;
      // Skip symlinks outright.
      if (FileSystemEntity.isLinkSync(abs)) {
        entries.add('${_relative(abs, base)} (symlink, skipped)');
        continue;
      }
      final rel = _relative(abs, base);
      final isDir = FileSystemEntity.typeSync(abs, followLinks: false) ==
          FileSystemEntityType.directory;
      entries.add(isDir ? '$rel/' : rel);
    }
    entries.sort();
    return entries;
  }

  String _relative(String abs, String prefix) =>
      abs.startsWith(prefix) ? abs.substring(prefix.length) : abs;
}
