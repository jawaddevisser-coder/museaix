# MuseAIX Privacy

MuseAIX is a third-party multi-account manager. It is not the official
Muse app and is not affiliated with Meta. This document describes what
data the app stores, where it goes, and which third parties it contacts.
It describes the code in this repository; provider services have their
own privacy policies.

## No analytics

MuseAIX contains no analytics, telemetry, advertising, or crash-reporting
SDKs. Nothing is sent to the MuseAIX developers. Network traffic goes
only to the services listed below, as a result of features you use.

## Data stored on your device

All app data stays in the app's private storage unless you explicitly
sync, export, or share it:

- **Account records**: provider, display name/alias, avatar reference,
  login state, quota text, per-account proxy settings.
- **Login sessions**: cookies and web storage live in an isolated
  Android WebView profile per account (or an isolated desktop profile).
  Accounts do not share sessions with each other. Cookie values are not
  copied into the app database.
- **Secrets** (sync password/token/passphrase, proxy credentials and
  subscription URLs, API keys, bot tokens, bridge/MCP tokens): encrypted
  at rest with AES-256-GCM under a random data key. On Android the data
  key is wrapped by a key in the Android Keystore; on desktop it is kept
  in a separate owner-only key file. Secrets are masked in the UI and
  are never shown in full after saving.
- **Chats, groups, notes, settings**: stored in the local database.
- **Auto Approve audit log** (`auto-approve-audit.jsonl` in app data):
  timestamp, account slot, request category, matched policy rule, and
  outcome for each automatic approval decision. Summaries are redacted
  before writing. You can view the tail of the log in Settings.
- **Logs**: diagnostic log lines are passed through a redaction layer
  (tokens, cookies, passwords, Authorization headers, JWTs, and URL
  credentials are masked). Raw payload traces are compiled out of
  release builds.

Android cloud backup and device-to-device transfer of app data are
disabled (`allowBackup=false` plus data-extraction rules). The supported
way to move data to another device is the encrypted sync bundle below.

## Sync and export (only when you enable them)

- **Encrypted sync bundle**: account/session data is encrypted with
  AES-256-GCM under a key derived from your sync passphrase
  (PBKDF2-HMAC-SHA256, 600,000 iterations) before it leaves the device.
  The sync server (WebDAV, GitHub Gist, or a self-hosted relay you
  configure) only ever stores ciphertext. Public sync URLs must be
  HTTPS; HTTP is accepted only for local/private hosts.
- **LAN sync**: when you start sharing on your local network, another
  device on that network can fetch the same encrypted bundle after you
  give it the PIN/passphrase. The QR code contains only the address,
  never credentials.
- **QR configuration codes** contain non-secret settings only; passwords,
  tokens, and passphrases are typed manually on the receiving device.
- **Cookie copy/import** (advanced feature) puts session cookies on the
  clipboard or reads them from text you paste, after an explicit
  warning. Treat copied cookies like passwords.

## Third-party services contacted

Depending on the features and providers you use, the app contacts:

- **AI providers you sign in to**: Muse (`muse.ai`, including the
  native-protocol gateway `*.metaaivm.com`), Hark (`app.hark.com`),
  Cue (`cue.im`), Manus (`manus.im`), Doubao, ChatGPT/OpenAI, Claude,
  Gemini, DeepSeek, Grok, Kimi, OpenRouter, and any custom provider or
  external-agent API endpoint you configure. Your prompts, files, and
  account session go to the provider you selected, under its terms.
- **Sign-in pages** of those providers (e.g. Google, Meta accounts
  center) inside the isolated account WebView.
- **Updater**: GitHub (`github.com/jawaddevisser-coder/museaix`,
  `api.github.com`) to check for and download updates over HTTPS.
  Downloads are verified against a mandatory SHA-256 digest before
  installation. The optional community list/discussions links still
  point at the upstream project on GitHub.
- **Sync endpoints you configure**: your WebDAV server, GitHub Gist, or
  self-hosted sync/relay server (ciphertext only, see above).
- **Proxy infrastructure you configure**: per-account proxies, proxy
  pools, and subscription URLs you add. Subscription fetching always
  verifies TLS certificates; there is no option to disable verification.
  The embedded sing-box engine resolves and routes traffic through the
  nodes you configured.
- **IP check**: when you test a proxy/connection, the app queries
  `ipinfo.io` and falls back to `api.ipify.org` to show the egress IP.
  This reveals the (proxied) IP address to those services.
- **DNS-over-HTTPS**: for protocol connections the app may resolve
  hostnames via `cloudflare-dns.com`, `dns.google`, or `dns.alidns.com`.
  Those resolvers see the hostnames being resolved.
- **IM bridges (desktop, opt-in)**: WeChat (`ilinkai.weixin.qq.com`)
  and QQ (`bots.qq.com`, `api.sgroup.qq.com`) when you connect those
  channels.
- **Web search (desktop tools)**: `html.duckduckgo.com` when an agent
  tool performs a web search.
- **Connectivity probes** to well-known endpoints may be used to test
  whether a proxy or network path works.

Local-only features (browser bridge, local MCP server, proxy bridge)
bind to `127.0.0.1` and are off by default.

## Permissions (Android)

- **Internet**: provider, sync, and updater traffic.
- **Camera**: QR-code scanning and camera use inside account pages.
- **Microphone / audio settings**: voice/video input inside account
  pages.
- **Notifications**: reply notifications, if you enable them.
- **Install packages**: only for the in-app updater to install a
  downloaded, digest-verified update after you confirm.

Cleartext HTTP is denied globally for web content (loopback excepted);
account pages load over HTTPS and mixed content is blocked.

## Your controls

- Delete an account to remove its record and isolated session profile.
- Auto Approve is off by default, only auto-approves clearly safe
  read-only requests once, and can be paused globally at any time;
  sensitive or unrecognised requests always wait for you.
- Sync, IM bridges, browser bridge, local MCP, and computer-use
  features are off until you enable them.
