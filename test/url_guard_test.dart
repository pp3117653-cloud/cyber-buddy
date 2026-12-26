import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:cyber_buddy/security/url_guard.dart';
import 'package:cyber_buddy/security/workspace.dart';

/// Fake DNS resolver for tests: maps host names to fabricated addresses.
/// Any *.example.com host resolves to a public IP unless specifically
/// overridden below; unknown hosts fail (simulating DNS outage).
Future<List<InternetAddress>> fakeDns(String host) async {
  const publicV4 = '93.184.216.34';
  final special = <String, List<String>>{
    'multi.example.com': [publicV4, '10.0.0.5'], // one private!
    'v6mapped.example.com': ['::ffff:192.168.1.1'],
  };
  final addrs = special[host];
  if (addrs != null) return addrs.map(InternetAddress.new).toList();
  if (host == 'example.com' || host.endsWith('.example.com')) {
    return [InternetAddress(publicV4)];
  }
  throw SocketException('no route to host');
}

UrlGuard guardWith({List<String> domains = const ['example.com'],
    Future<List<InternetAddress>> Function(String)? dns}) {
  return UrlGuard(
    allowedDomains: domains,
    resolveDns: dns ?? fakeDns,
  );
}

void main() {
  group('scheme and host rules', () {
    test('plain http is rejected', () async {
      final g = guardWith();
      expect(
        () => g.check('http://example.com/page'),
        throwsA(isA<SecurityError>()),
      );
    });

    test('non-allowlisted domain is rejected', () async {
      final g = guardWith(domains: ['example.com']);
      expect(
        () => g.check('https://evil.example.net/x'),
        throwsA(isA<SecurityError>()),
      );
    });

    test('lookalike domains are rejected (suffix on dot boundary)', () async {
      final g = guardWith(domains: ['example.com']);
      expect(
        () => g.check('https://example.com.evil.io/'),
        throwsA(isA<SecurityError>()),
      );
      expect(
        () => g.check('https://notexample.com/'),
        throwsA(isA<SecurityError>()),
      );
    });

    test('subdomains of allowlisted domains are allowed', () async {
      final g = guardWith(domains: ['example.com']);
      await g.check('https://docs.example.com/guide');
      await g.check('https://api.deep.nested.example.com/v1');
    });

    test('credentials embedded in URL are rejected', () async {
      final g = guardWith(domains: ['example.com']);
      expect(
        () => g.check('https://user:pass@example.com/'),
        throwsA(isA<SecurityError>()),
      );
    });

    test('non-443 ports are rejected', () async {
      final g = guardWith(domains: ['example.com']);
      expect(
        () => g.check('https://public.example.com:8443/'),
        throwsA(isA<SecurityError>()),
      );
    });
  });

  group('private address protection (SSRF)', () {
    test('private IP literals are rejected', () async {
      final g = guardWith(domains: ['10.0.0.8', '127.0.0.1', '192.168.1.1']);
      for (final url in [
        'https://10.0.0.8/metadata',
        'https://127.0.0.1:443/anything',
        'https://192.168.1.1/router',
      ]) {
        expect(
          () => g.check(url),
          throwsA(isA<SecurityError>()),
          reason: url,
        );
      }
    });

    test('DNS resolving to a private address is rejected', () async {
      final g = guardWith(domains: ['example.com']);
      expect(
        () => g.check('https://multi.example.com/'),
        throwsA(isA<SecurityError>()),
      );
    });

    test('DNS failure fails closed', () async {
      final g = guardWith(domains: ['example.com']);
      expect(
        () => g.check('https://missing.example.org/'),
        throwsA(isA<SecurityError>()),
      );
    });

    test('IPv6 private ranges are rejected', () async {
      final g = guardWith(domains: ['v6mapped.example.com']);
      expect(
        () => g.check('https://v6mapped.example.com/'),
        throwsA(isA<SecurityError>()),
      );
    });
  });

  group('redirect re-validation', () {
    test('redirect to non-https is denied', () async {
      final g = guardWith(domains: ['example.com']);
      final current = Uri.parse('https://public.example.com/a');
      expect(
        () => g.checkRedirect('http://public.example.com/b', current),
        throwsA(isA<SecurityError>()),
      );
    });

    test('redirect to non-allowlisted domain is denied', () async {
      final g = guardWith(domains: ['example.com']);
      final current = Uri.parse('https://public.example.com/a');
      expect(
        () => g.checkRedirect('https://evil.example.net/b', current),
        throwsA(isA<SecurityError>()),
      );
    });

    test('redirect to private address is denied', () async {
      final g = guardWith(domains: ['example.com', '169.254.169.254']);
      final current = Uri.parse('https://public.example.com/a');
      expect(
        () => g.checkRedirect('https://169.254.169.254/latest/meta-data/', current),
        throwsA(isA<SecurityError>()),
      );
    });

    test('redirect to allowlisted public domain passes', () async {
      final g = guardWith(domains: ['example.com']);
      final current = Uri.parse('https://public.example.com/a');
      await g.checkRedirect('https://docs.example.com/b', current);
    });
  });

  group('isPrivateAddress', () {
    test('classifies the whole private spectrum', () {
      bool priv(String ip) => isPrivateAddress(InternetAddress(ip));
      expect(priv('10.1.2.3'), isTrue);
      expect(priv('172.16.0.1'), isTrue);
      expect(priv('172.31.255.1'), isTrue);
      expect(priv('172.32.0.1'), isFalse);
      expect(priv('192.168.0.1'), isTrue);
      expect(priv('127.0.0.1'), isTrue);
      expect(priv('0.0.0.0'), isTrue);
      expect(priv('169.254.10.10'), isTrue);
      expect(priv('100.64.0.1'), isTrue);
      expect(priv('100.128.0.1'), isFalse);
      expect(priv('::1'), isTrue);
      expect(priv('fe80::1'), isTrue);
      expect(priv('fd00::1'), isTrue);
      expect(priv('::ffff:10.0.0.1'), isTrue);
      expect(priv('8.8.8.8'), isFalse);
      expect(priv('93.184.216.34'), isFalse);
    });
  });
}
