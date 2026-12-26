import 'dart:async';
import 'dart:io';

/// Shared fake DNS resolver for tool-layer tests: *.example.com resolves to
/// a public address; specific hostile hosts are overridden.
Future<List<InternetAddress>> fakeDns(String host) async {
  const publicV4 = '93.184.216.34';
  if (host == 'example.com' || host.endsWith('.example.com')) {
    return [InternetAddress(publicV4)];
  }
  throw SocketException('no route to host');
}
