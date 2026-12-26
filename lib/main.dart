import 'dart:io';

import 'package:flutter/material.dart';
import 'package:path_provider/path_provider.dart';
import 'package:provider/provider.dart';

import 'chat/chat_controller.dart';
import 'core/log_store.dart';
import 'core/session_store.dart';
import 'core/settings.dart';
import 'core/theme.dart';
import 'ui/chat_page.dart';
import 'ui/log_page.dart';
import 'ui/sessions_page.dart';
import 'ui/settings_page.dart';

Future<void> main() async {
  WidgetsFlutterBinding.ensureInitialized();
  final docs = await getApplicationDocumentsDirectory();

  final settingsStore = SettingsStore(docsDir: () async => docs);
  final settings = await settingsStore.load();

  final sessionStore = SessionStore(Directory('${docs.path}/sessions'));
  final log = LogStore();

  runApp(CyberBuddyApp(
    settings: settings,
    settingsStore: settingsStore,
    sessionStore: sessionStore,
    docsDir: docs,
    log: log,
  ));
}

class CyberBuddyApp extends StatelessWidget {
  final AppSettings settings;
  final SettingsStore settingsStore;
  final SessionStore sessionStore;
  final Directory docsDir;
  final LogStore log;

  const CyberBuddyApp({
    super.key,
    required this.settings,
    required this.settingsStore,
    required this.sessionStore,
    required this.docsDir,
    required this.log,
  });

  @override
  Widget build(BuildContext context) {
    return MultiProvider(
      providers: [
        ChangeNotifierProvider(
          create: (_) => ChatController(
            settingsStore: settingsStore,
            sessionStore: sessionStore,
            docsDir: docsDir,
            log: log,
            settings: settings,
          ),
        ),
      ],
      child: Consumer<ChatController>(
        builder: (context, controller, _) {
          return MaterialApp(
            title: 'Cyber Buddy',
            debugShowCheckedModeBanner: false,
            theme: AppThemes.light(),
            darkTheme: AppThemes.dark(),
            themeMode: controller.settings.darkMode
                ? ThemeMode.dark
                : ThemeMode.light,
            home: const SessionsPage(),
            routes: {
              '/settings': (_) => const SettingsPage(),
              '/log': (_) => const LogPage(),
            },
          );
        },
      ),
    );
  }
}

/// Keep a reference so tree-shaking never drops pages registered by name.
// ignore: unused_element
const _registeredRoutes = {ChatPage, SettingsPage, LogPage, SessionsPage};
