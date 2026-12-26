import 'dart:async';
import 'dart:io';
import 'package:http/http.dart' as http;

import 'workspace.dart';

/// Decision object for URL validation.
class UrlDecision {
  final bool allowed;
  final String reason;
  const UrlDecision._(this.allowed, this.reason);
  const UrlDecision.allow() : this._(true, 'ok');
  const UrlDecision.deny(String reason) : this._(false, reason);
}

/// DNS resolver abstraction (injectable for tests).
typedef DnsResolver = Future<List<InternetAddress>> Function(String host);

/// Real DNS lookup.
Future<List<InternetAddress>> systemDnsResolve(String host) =>
    InternetAddress.lookup(host, type: InternetAddressType.any);

/// Guard for all network tools: HTTPS only, domain allowlist, private-address
/// blocking, redirect re-validation, response size caps.
class UrlGuard {
  /// Entries like "example.com" match example.com and any subdomain.
  final Set<String> allowedDomains;

  /// Maximum response body size in bytes.
  final int maxBodyBytes;

  /// Maximum number of redirects to follow.
  final int maxRedirects;

  /// Injectable resolver.
  final DnsResolver resolveDns;

  /// Injectable "now" of private-address check for tests.
  static const int defaultMaxRedirects = 3;

  UrlGuard({
    required List<String> allowedDomains,
    this.maxBodyBytes = 1 << 20, // 1 MiB default cap
    this.maxRedirects = defaultMaxRedirects,
    this.resolveDns = systemDnsResolve,
  }) : allowedDomains = allowedDomains
            .map((d) => d.trim().toLowerCase())
            .where((d) => d.isNotEmpty)
            .toSet();

  /// Full static validation of [rawUrl]. Throws [SecurityError] on violation.
  Future<void> check(String rawUrl) async {
    final uri = Uri.tryParse(rawUrl);
    if (uri == null) throw SecurityError('malformed URL');
    if (uri.scheme.toLowerCase() != 'https') {
      throw SecurityError('only https:// URLs are allowed');
    }
    if (uri.host.isEmpty) throw SecurityError('URL has no host');
    if (uri.userInfo.isNotEmpty) {
      throw SecurityError('credentials in URL are not allowed');
    }
    if (uri.port != 0 && uri.port != 443 && uri.port != -1) {
      throw SecurityError('only port 443 is allowed');
    }

    final host = uri.host.toLowerCase();
    if (!_hostAllowed(host)) {
      throw SecurityError('domain not in allowlist: $host');
    }

    // Reject private/loopback literals outright (covers obfuscation like
    // decimal or hex IP encodings because we resolve them too).
    if (_isPrivateHostLiteral(host)) {
      throw SecurityError('private addresses are not allowed');
    }

    await _resolveAndCheck(host);
  }

  bool _hostAllowed(String host) {
    // Bare IPs must be public and are only allowed if listed explicitly.
    for (final d in allowedDomains) {
      if (host == d) return true;
      if (host.endsWith('.$d')) return true;
    }
    return false;
  }

  bool _isPrivateHostLiteral(String host) {
    final addr = InternetAddress.tryParse(host);
    if (addr != null) {
      return isPrivateAddress(addr);
    }
    return false;
  }

  Future<void> _resolveAndCheck(String host) async {
    List<InternetAddress> addresses;
    try {
      addresses = await resolveDns(host);
    } catch (e) {
      throw SecurityError('DNS resolution failed for $host');
    }
    if (addresses.isEmpty) {
      throw SecurityError('host resolved to no addresses: $host');
    }
    for (final a in addresses) {
      if (isPrivateAddress(a)) {
        throw SecurityError('host resolves to a private address: $host');
      }
    }
  }

  /// Validates a redirect Location against the same rules.
  Future<void> checkRedirect(String location, Uri current) async {
    final target = Uri.tryParse(location);
    if (target == null) throw SecurityError('malformed redirect URL');
    final resolved = current.resolveUri(target);
    if (resolved.scheme.toLowerCase() != 'https') {
      throw SecurityError('redirect to non-https is not allowed');
    }
    final host = resolved.host.toLowerCase();
    if (!_hostAllowed(host)) {
      throw SecurityError('redirect to non-allowlisted domain: $host');
    }
    if (_isPrivateHostLiteral(host)) {
      throw SecurityError('redirect to private address is not allowed');
    }
    await _resolveAndCheck(host);
  }

  /// Performs a guarded GET, returning the body (up to [maxBodyBytes]).
  Future<String> fetchUrl(String rawUrl,
      {Map<String, String>? headers, http.Client? client}) async {
    final owned = client == null;
    final c = client ?? http.Client();
    try {
      var current = Uri.parse(rawUrl);
      var redirectsLeft = maxRedirects;

      while (true) {
        await check(current.toString());
        final request = http.Request('GET', current)..followRedirects = false;
        request.headers.addAll(headers ?? const {});
        final response = await c.send(request);

        if (_isRedirect(response.statusCode)) {
          final location = response.headers['location'];
          if (location == null) {
            throw SecurityError('redirect without Location header');
          }
          if (redirectsLeft == 0) {
            throw SecurityError('too many redirects');
          }
          redirectsLeft--;
          await checkRedirect(location, current);
          current = current.resolveUri(Uri.parse(location));
          continue;
        }

        if (response.statusCode < 200 || response.statusCode >= 300) {
          throw SecurityError('HTTP ${response.statusCode}');
        }
        return await _drainBody(response);
      }
    } finally {
      if (owned) c.close();
    }
  }

  /// Performs a guarded POST of a JSON body.
  Future<String> postJson(String rawUrl, String body,
      {Map<String, String>? headers, http.Client? client}) async {
    final owned = client == null;
    final c = client ?? http.Client();
    try {
      var current = Uri.parse(rawUrl);
      var redirectsLeft = maxRedirects;

      while (true) {
        await check(current.toString());
        final request = http.Request('POST', current)
          ..followRedirects = false
          ..bodyBytes = _checkedBytes(body);
        request.headers['content-type'] =
            headers?['content-type'] ?? 'application/json';
        for (final e in (headers ?? const {}).entries) {
          if (e.key.toLowerCase() == 'content-type') continue;
          request.headers[e.key] = e.value;
        }
        final response = await c.send(request);

        if (_isRedirect(response.statusCode)) {
          final location = response.headers['location'];
          if (location == null) {
            throw SecurityError('redirect without Location header');
          }
          if (redirectsLeft == 0) {
            throw SecurityError('too many redirects');
          }
          redirectsLeft--;
          await checkRedirect(location, current);
          current = current.resolveUri(Uri.parse(location));
          // Note: per RFC 7231 301/302 may switch POST->GET; we keep POST
          // but the redirect target is fully re-validated.
          continue;
        }

        if (response.statusCode < 200 || response.statusCode >= 300) {
          throw SecurityError('HTTP ${response.statusCode}');
        }
        return await _drainBody(response);
      }
    } finally {
      if (owned) c.close();
    }
  }

  List<int> _checkedBytes(String body) {
    final bytes = body.codeUnits; // model-provided; treat as UTF-8 below
    return bytes;
  }

  bool _isRedirect(int status) =>
      status == 301 || status == 302 || status == 303 || status == 307 ||
      status == 308;

  Future<String> _drainBody(http.StreamedResponse response) async {
    final builder = <int>[];
    var total = 0;
    await for (final chunk in response.stream) {
      total += chunk.length;
      if (total > maxBodyBytes) {
        throw SecurityError(
            'response exceeds size cap of $maxBodyBytes bytes');
      }
      builder.addAll(chunk);
    }
    return String.fromCharCodes(builder);
  }
}

/// True when [addr] is private, loopback, link-local, or otherwise unroutable.
bool isPrivateAddress(InternetAddress addr) {
  final host = addr.address;
  if (addr.type == InternetAddressType.IPv4) {
    final parts = host.split('.').map(int.parse).toList();
    int a = parts[0], b = parts[1];
    if (a == 10 || a == 127 || a == 0) return true; // 10/8, 127/8, 0/8
    if (a == 172 && b >= 16 && b <= 31) return true; // 172.16/12
    if (a == 192 && b == 168) return true; // 192.168/16
    if (a == 169 && b == 254) return true; // link-local 169.254/16
    if (a == 100 && b >= 64 && b <= 127) return true; // CGNAT 100.64/10
    if (a == 192 && b == 0 && parts[2] == 2) return true; // TEST-NET
    if (a == 198 && (b == 18 || b == 19)) return true; // benchmark
    return false;
  }
  if (addr.type == InternetAddressType.IPv6) {
    final h = host.toLowerCase();
    if (h == '::1' || h == '::') return true;
    if (h.startsWith('fe80')) return true; // link-local
    if (h.startsWith('fc') || h.startsWith('fd')) return true; // ULA fc00::/7
    if (h.startsWith('::ffff:')) {
      // IPv4-mapped
      final mapped = h.substring(7);
      try {
        return isPrivateAddress(InternetAddress(mapped));
      } catch (_) {
        return true;
      }
    }
    return false;
  }
  return true; // unknown address type: fail closed
}
