import 'dart:convert';
import 'dart:io';

import 'package:flutter_secure_storage/flutter_secure_storage.dart';

/// App settings. The API key is stored ONLY in flutter_secure_storage
/// (Android Keystore-backed). It never appears in code, logs, tests, or
/// exports; [toString] and [toMap] deliberately exclude it.
class AppSettings {
  final String baseUrl;
  final String model;
  final int timeoutSeconds;
  final int maxSteps;
  final List<String> allowedDomains;
  final bool darkMode;

  /// Not persisted by this class; lives in secure storage only.
  final String apiKey;

  const AppSettings({
    this.baseUrl = 'http://127.0.0.1:11436/v1',
    this.model = 'cyberbuddy-cpu',
    this.timeoutSeconds = 300,
    this.maxSteps = 8,
    this.allowedDomains = const [],
    this.darkMode = false,
    this.apiKey = '',
  });

  AppSettings copyWith({
    String? baseUrl,
    String? model,
    int? timeoutSeconds,
    int? maxSteps,
    List<String>? allowedDomains,
    bool? darkMode,
    String? apiKey,
  }) =>
      AppSettings(
        baseUrl: baseUrl ?? this.baseUrl,
        model: model ?? this.model,
        timeoutSeconds: timeoutSeconds ?? this.timeoutSeconds,
        maxSteps: maxSteps ?? this.maxSteps,
        allowedDomains: allowedDomains ?? this.allowedDomains,
        darkMode: darkMode ?? this.darkMode,
        apiKey: apiKey ?? this.apiKey,
      );

  /// Settings WITHOUT the key — safe to persist/log/debug-print.
  Map<String, dynamic> toMap() => {
        'baseUrl': baseUrl,
        'model': model,
        'timeoutSeconds': timeoutSeconds,
        'maxSteps': maxSteps,
        'allowedDomains': allowedDomains,
        'darkMode': darkMode,
      };

  factory AppSettings.fromMap(Map<String, dynamic> map,
      {String apiKey = ''}) {
    return AppSettings(
      baseUrl: map['baseUrl'] as String? ?? 'http://127.0.0.1:11436/v1',
      model: map['model'] as String? ?? 'cyberbuddy-cpu',
      timeoutSeconds: (map['timeoutSeconds'] as num?)?.toInt() ?? 300,
      maxSteps: (map['maxSteps'] as num?)?.toInt() ?? 8,
      allowedDomains:
          (map['allowedDomains'] as List?)?.cast<String>() ?? const [],
      darkMode: map['darkMode'] as bool? ?? false,
      apiKey: apiKey,
    );
  }

  @override
  String toString() =>
      'AppSettings(baseUrl: $baseUrl, model: $model, maxSteps: $maxSteps, '
      'apiKey: «hidden»)';
}

/// Loads/saves settings; the key goes to secure storage, everything else to
/// the app documents directory as JSON.
class SettingsStore {
  static const _secureKey = 'cyberbuddy_api_key';
  final FlutterSecureStorage _secure;
  final Future<Directory> Function() _docsDir;

  SettingsStore({
    FlutterSecureStorage? secureStorage,
    required Future<Directory> Function() docsDir,
  })  : _secure = secureStorage ??
            const FlutterSecureStorage(
              aOptions: AndroidOptions(encryptedSharedPreferences: true),
            ),
        _docsDir = docsDir;

  Future<AppSettings> load() async {
    // Secure storage can throw on some devices (Keystore issues, broken
    // legacy encrypted prefs after reinstalls / signing changes). Startup
    // must NEVER die because of that: fall back to an empty key and let
    // the user re-enter it in Settings.
    String key = '';
    try {
      key = await _secure.read(key: _secureKey) ?? '';
    } catch (_) {
      key = '';
    }
    try {
      final file = await _jsonFile();
      if (!file.existsSync()) return AppSettings(apiKey: key);
      final map =
          jsonDecode(file.readAsStringSync()) as Map<String, dynamic>;
      return AppSettings.fromMap(map, apiKey: key);
    } catch (_) {
      return AppSettings(apiKey: key);
    }
  }

  Future<void> save(AppSettings s) async {
    if (s.apiKey.isNotEmpty) {
      try {
        await _secure.write(key: _secureKey, value: s.apiKey);
      } catch (_) {
        // Never let a secure-storage failure block saving the other
        // settings or crash the settings screen.
      }
    }
    final file = await _jsonFile();
    await file.writeAsString(jsonEncode(s.toMap()));
  }

  Future<String?> readApiKey() async {
    try {
      return await _secure.read(key: _secureKey);
    } catch (_) {
      return null;
    }
  }

  Future<File> _jsonFile() async {
    final dir = await _docsDir();
    return File('${dir.path}/settings.json');
  }
}
