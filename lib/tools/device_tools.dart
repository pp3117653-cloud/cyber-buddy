import 'dart:io';

import '../security/workspace.dart';

/// Non-identifying device information for the device_info tool.
///
/// No serial numbers, no MACs, no IMEI, no accounts, no location —
/// only what is needed for the agent to reason about its environment.
class DeviceInfo {
  static Map<String, dynamic> collect(Workspace workspace) {
    return {
      'platform': Platform.operatingSystem,
      'platformVersion': Platform.operatingSystemVersion,
      'locale': Platform.localeName,
      'dartRuntime': {
        'version': Platform.version,
      },
      'workspace': {
        'displayName': 'workspace (sandboxed)',
        'fileCount': _countFiles(workspace.canonicalRoot),
      },
      'numberOfProcessors': Platform.numberOfProcessors,
      'timestamp': DateTime.now().toUtc().toIso8601String(),
    };
  }

  static int _countFiles(String root) {
    try {
      return Directory(root).listSync(recursive: true, followLinks: false).length;
    } catch (_) {
      return 0;
    }
  }
}
