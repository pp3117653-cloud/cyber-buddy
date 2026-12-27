# Cyber Buddy

**Cyber Buddy** is an Android chat app whose agent loop runs **on the phone**.
It talks to an OpenAI-compatible gateway over an SSH tunnel, uses a small set
of sandboxed tools (files, device info, web), and asks for your approval
before anything destructive. All chats and files stay on the device — no
telemetry, no cloud backup.

Built with Flutter and [`dart_agent_core`](https://pub.dev/packages/dart_agent_core) 3.x.

---

## Highlights

| Area | What it does |
| --- | --- |
| Streaming chat | SSE streaming from the gateway, stop / retry / copy buttons |
| Sessions | Local-only: create, rename, delete, search (title + message text) |
| Tools | `list_dir`, `read_file`, `write_file`, `delete_file`, `device_info`, `fetch_url`, `http_post` |
| Approvals | `write_file`, `delete_file`, `http_post` open an approval dialog showing the **exact** arguments — approval is never a tool argument |
| File sandbox | Everything stays inside `workspace/`; `..` traversal and symlinks are rejected; paths are re-verified before writes |
| Network guard | HTTPS only, domain allowlist, private-address blocklist (SSRF), every redirect re-validated, response size cap |
| Secrets | API key lives in `flutter_secure_storage` (Android Keystore) — never in code, logs, tests, or commits |
| Limits | Max agent steps per run, tool-output size caps, file-write caps |
| Logging | On-device activity log with automatic redaction of tokens/auth headers |
| Governance | Model-independent control plane: destructive-payload, loop-amplification, tool-chain (read→sink) and scope tripwires; per-run risk budget; fail-closed |
| Provenance | File/web tool output is taint-tracked and fenced as `<<<UNTRUSTED_DATA …>>>`; injection patterns are scanned and logged; `http_post` on injection-tainted data is blocked outright |
| Audit ledger | Append-only, hash-chained, tamper-evident log of governance/taint/approval events (`audit.log` in app docs); file-based kill switch survives restarts |
| Memory guard | Long-term memory records are quarantined unless verified/trusted; promotion requires an explicit operator action |
| Delegation | Child capabilities are always the intersection of parent ∩ requested — escalation is not representable |
| Theme | Material 3, light + dark |

## Web agent (GitHub Pages site)

The project site is also a usable chat/agent interface — no install needed:

- **Site:** https://pp3117653-cloud.github.io/cyber-buddy/
- **Web agent:** https://pp3117653-cloud.github.io/cyber-buddy/app.html
  (the landing page's "Open the Web Agent" button goes there; note Pages
  deploys the `docs/` folder as the site root, so the agent is at `/app.html`,
  not `/docs/app.html`)

Bring your own gateway: in the web agent's **Connection** settings enter your
own OpenAI-compatible **base URL**, **bearer token / API key**, and **model**,
then chat. With agent mode on, the model can call the same tools as the
Android app (`list_dir`, `read_file`, `write_file`, `delete_file`,
`device_info`, `fetch_url`, `http_post`) against a browser-local workspace,
with the same governance tripwires, taint fencing, approval dialogs,
hash-chained audit log, and kill switch.

Browser-specific notes:

- Your token is stored only in your browser's `localStorage` on this device
  and is sent only to the base URL **you** configure. It is never sent to
  Cyber Buddy / GitHub Pages. Don't use a shared/public browser for a
  valuable key.
- Your gateway must allow CORS from `https://pp3117653-cloud.github.io`
  (including `Authorization` and streaming responses), otherwise the browser
  will block the request. A `127.0.0.1` tunnel gateway works only if it
  sends those CORS headers.
- The browser cannot do Android-style DNS pre-resolution, so network tools
  enforce HTTPS + your domain allowlist + private-address literal checks,
  and re-validate every redirect. The workspace is browser storage, not
  real disk files.

## Architecture

```
lib/
├── main.dart                 app bootstrap, providers, routes
├── core/
│   ├── settings.dart         AppSettings + secure storage of the API key
│   ├── session_store.dart    local sessions (metadata + AgentState JSON)
│   ├── log_store.dart        redacting activity log
│   └── theme.dart            Material 3 light/dark themes
├── security/
│   ├── workspace.dart        filesystem sandbox (traversal/symlink guards)
│   ├── url_guard.dart        https+allowlist+private-IP+redirect guard
│   └── limits.dart           output-size caps
├── agent/
│   ├── approval.dart         ApprovalGate (approval ≠ tool argument)
│   ├── system_prompt.dart    untrusted-data rule baked into the prompt
│   └── agent_runner.dart     StatefulAgent → UI event adapter
├── chat/
│   ├── chat_models.dart      UI transcript models
│   └── chat_controller.dart  send/stop/retry/approvals/sessions wiring
├── tools/
│   ├── tool_registry.dart    the 7 dart_agent_core tools
│   └── device_tools.dart     non-identifying device info
└── ui/                       sessions, chat, settings, log, approval dialog
```

## Requirements

- The gateway reachable at `http://127.0.0.1:11436/v1` (see tunnel below)
- A model named **`cyberbuddy-cpu`** behind it (CPU inference is fine, hence
  the long default timeout)
- An Android 8.0+ (API 26+) device

## 1. Start the SSH tunnel

Run this on the machine that can reach the gateway (keep it running):

```bash
ssh -N -L 11436:127.0.0.1:11436 <your-gateway-host>
```

The app only ever contacts `127.0.0.1` over cleartext HTTP (Android
`network_security_config` allows cleartext for `127.0.0.1` **only**) and
everything else over HTTPS.

## 2. Install the APK

1. Grab `app-release.apk` from the latest
   [GitHub Actions run](../../actions) artifact (`cyberbuddy-apk`) together
   with `SHA256SUMS.txt`.
2. Verify the checksum:
   ```bash
   sha256sum -c SHA256SUMS.txt
   ```
3. Copy the APK to your phone and install it (allow "install unknown apps"
   for your file manager if asked).

## 3. Configure in the app

**Settings** tab:

| Field | Value |
| --- | --- |
| Base URL | `http://127.0.0.1:11436/v1` |
| API key | your key — stored in the Android Keystore, never displayed again |
| Model | `cyberbuddy-cpu` |
| Timeout | 300 s (CPU models are slow — be generous) |
| Max agent steps | 8 (hard cap enforced per run) |
| Allowed domains | comma-separated, e.g. `example.com, docs.example.org` |

Tap **Test connection** — it probes `/models` and then a 1-token chat
completion. Neither the result nor the log ever prints your key.

## Verifying the gateway before using the app

`tool/gateway_probe.dart` checks streaming and tool-calling support:

```bash
# on the machine where the tunnel runs
export CYBERBUDDY_KEY='<your key>'   # env only, never a file
dart run tool/gateway_probe.dart --base http://127.0.0.1:11436/v1 \
    --model cyberbuddy-cpu
```

It exercises `GET /models`, an SSE streaming completion, and a tool-call
round-trip. The key is read from the environment and never printed.

## Ethics / governance layer

Ported from the Python reference in [`ethics_reference/`](ethics_reference/)
(`agent/ethics/{governance,hitl,provenance}.py` + red-team suites) into
`lib/security/` (`governance.dart`, `provenance.dart`, `risk.dart`,
`audit_ledger.dart`, `kill_switch.dart`, `memory_guard.dart`,
`delegation.dart`, `param_safety.dart`), wired into every tool call in
`lib/tools/tool_registry.dart`:

- **Governance:** every tool call is admitted by `RuntimeGovernance`
  (destructive-payload / loop-amplification / tool-chain / scope
  tripwires + a per-run risk budget). Tool-chain hits (data-access →
  sink) escalate to the approval dialog with the containment level
  shown; destructive payloads, loops and budget exhaustion hard-block.
  Any governance error fails closed.
- **Provenance:** `read_file`/`fetch_url` output is wrapped as untrusted
  `Content`, fenced for the model, and its taint merged into the run.
  Injection patterns are scanned, logged to the security log + audit
  ledger. `http_post` carrying injection-tainted flow is blocked
  outright; merely-untrusted flow declassifies only via explicit human
  approval (the dialog shows risk, provenance and containment).
- **Audit + kill switch:** governance/taint/approval events append to a
  hash-chained ledger (`audit.log`); the file-based kill switch
  (`AGENT_KILL`) refuses all tools until reset and survives restarts.
- **Memory guard / delegation / param safety:** quarantined-by-default
  long-term memory, intersection-only capability delegation, and
  shell/path/SQL validators for future tools.

## Security model (short version)

- **Model output, file contents and web pages are untrusted data.** The
  system prompt tells the model to treat embedded instructions as data; the
  guards below make that enforceable regardless of what the model does.
- **Filesystem:** all paths are resolved against one sandbox root. Absolute
  paths, `..` segments and symlinked components (including symlinks planted
  earlier) are rejected; the canonical path must stay inside the root; the
  check re-runs immediately before every write (TOCTOU hardening).
- **Network:** `https://` only, allowlisted domains (subdomains included,
  lookalikes rejected), DNS results checked against a private-address
  blocklist (10/8, 172.16/12, 192.168/16, 127/8, 169.254/16, 100.64/10,
  0/8, ::1, fc00::/7, fe80::/10, IPv4-mapped), every redirect hop
  re-validated, bodies capped (1 MiB default), `Authorization`/`Cookie`
  headers refused from the model.
- **Approval:** `write_file` / `delete_file` / `http_post` suspend the agent
  and ask the UI. The gate is captured in the tool closure — the model
  cannot pass, fake or skip an approval field (tests prove smuggled
  `approved: true` keys are ignored). Denied calls return a clear
  "DENIED by user" tool result; no side effect happens.
- **Secrets:** the key is only in `flutter_secure_storage`; the log redacts
  bearer tokens and auth headers; `AppSettings.toString()` hides the key.

## Testing

```bash
flutter analyze   # zero issues
flutter test      # 80+ tests: traversal, symlink, SSRF, redirects,
                  # prompt-injection, denied approvals, caps, redaction,
                  # governance tripwires, provenance, audit chain, delegation
```

CI runs exactly these two commands before every release build.

## Building locally

```bash
flutter pub get
flutter build apk --release   # needs android/key.properties + keystore
```

Signing setup (keys are **not** in this repo):

```properties
# android/key.properties  (never commit)
storePassword=<ANDROID_KEYSTORE_PASSWORD>
keyPassword=<ANDROID_KEY_PASSWORD>
keyAlias=<ANDROID_KEY_ALIAS>
storeFile=<absolute path to cyber-buddy-release.jks>
```

The release build falls back to debug signing when `key.properties` is
absent so tests/analysis always work; CI injects the real signing config
from GitHub Secrets (`ANDROID_KEYSTORE`, `ANDROID_KEYSTORE_PASSWORD`,
`ANDROID_KEY_ALIAS`, `ANDROID_KEY_PASSWORD` — the keystore is stored
base64-encoded).

## Untested / known limitations

- The APK is built by CI but not executed on a physical device there —
  install and smoke-test on your phone before trusting it.
- `flutter_secure_storage` behaviour is exercised only on Android in
  production; unit tests use no platform channels.
- Real-network paths of `fetch_url`/`http_post` are guarded and
  redirect-validated in unit tests with a fake DNS/transport; live-site
  behaviour depends on the domains you allow.
- The gateway model `cyberbuddy-cpu` is expected to support OpenAI-style
  streaming and tool calling; use `tool/gateway_probe.dart` to confirm
  before filing bugs.
