//! Secure storage for non-cookie secrets (MuseAIX security stage 1a, S1/S2).
//!
//! Design: every known secret field in the local store is encrypted at rest
//! with AES-256-GCM under a random 256-bit data-encryption key (DEK). The
//! in-memory store always holds plaintext; encryption happens only at the
//! persistence boundary (SQLite payloads / legacy accounts.json), decryption
//! right after loading. Legacy plaintext values are detected on load and the
//! caller re-persists so they become ciphertext (one-time migration).
//!
//! DEK protection:
//! - Android: the DEK is wrapped by a non-exportable AES-GCM key in the
//!   Android Keystore (Kotlin plugin `account-session`, alias
//!   `museaix_secret_wrap_key_v1`); only the wrapped blob is stored on disk
//!   (`secret.key.wrapped` in the app data dir).
//! - Desktop / other: the DEK lives in `secret.key` in the app data dir with
//!   0600 permissions on Unix. This is weaker than a hardware-backed
//!   keystore (any process running as the user can read it) but keeps secrets
//!   out of the database file itself; documented as a fallback.
//!
//! Snapshot masking (S2): secrets sent to the frontend are replaced with
//! [`MASKED_SECRET`]. When the frontend sends that sentinel back unchanged,
//! [`resolve_secret_input`] restores the stored value, so saving settings
//! never overwrites a real secret with the mask. Clearing the field (empty
//! string) deletes the secret; typing a new value replaces it.

use crate::storage::AccountsStoreFile;
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use rand::rngs::OsRng;
use rand::RngCore;
use std::fs;
use std::path::{Path, PathBuf};

/// Prefix marking an at-rest encrypted secret value: `museaix-enc:v1:<b64>`.
pub const ENCRYPTED_PREFIX: &str = "museaix-enc:v1:";
/// Sentinel shown to the frontend instead of a stored secret.
pub const MASKED_SECRET: &str = "••••••••";

const DEK_FILE: &str = "secret.key";
const WRAPPED_DEK_FILE: &str = "secret.key.wrapped";

#[derive(Clone)]
pub struct SecretKey([u8; 32]);

impl SecretKey {
  pub fn from_bytes(bytes: [u8; 32]) -> Self {
    Self(bytes)
  }

  pub fn generate() -> Self {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    Self(bytes)
  }

  fn as_bytes(&self) -> &[u8; 32] {
    &self.0
  }
}

impl std::fmt::Debug for SecretKey {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    f.write_str("SecretKey(<redacted>)")
  }
}

pub fn is_encrypted_value(value: &str) -> bool {
  value.starts_with(ENCRYPTED_PREFIX)
}

pub fn is_masked_secret(value: &str) -> bool {
  value == MASKED_SECRET
}

/// Replace a secret with the mask sentinel for frontend display.
/// Empty stays empty so the UI can distinguish "not set".
pub fn mask_secret(value: &str) -> String {
  if value.is_empty() {
    String::new()
  } else {
    MASKED_SECRET.to_string()
  }
}

/// Resolve a secret value coming back from the frontend: the mask sentinel
/// means "unchanged", anything else (including empty = clear) is literal.
pub fn resolve_secret_input(input: &str, stored: &str) -> String {
  if is_masked_secret(input) {
    stored.to_string()
  } else {
    input.to_string()
  }
}

fn encrypt_value(key: &SecretKey, aad: &str, plaintext: &str) -> Result<String, String> {
  let cipher = Aes256Gcm::new_from_slice(key.as_bytes())
    .map_err(|_| "Gagal menginisialisasi enkriptor penyimpanan kunci".to_string())?;
  let mut nonce_bytes = [0u8; 12];
  OsRng.fill_bytes(&mut nonce_bytes);
  let ciphertext = cipher
    .encrypt(
      Nonce::from_slice(&nonce_bytes),
      Payload {
        msg: plaintext.as_bytes(),
        aad: aad.as_bytes(),
      },
    )
    .map_err(|_| "Gagal mengenkripsi kunci lokal".to_string())?;
  let mut blob = nonce_bytes.to_vec();
  blob.extend_from_slice(&ciphertext);
  Ok(format!("{ENCRYPTED_PREFIX}{}", B64.encode(blob)))
}

fn decrypt_value(key: &SecretKey, aad: &str, value: &str) -> Result<String, String> {
  let encoded = value
    .strip_prefix(ENCRYPTED_PREFIX)
    .ok_or_else(|| "Format kunci lokal tidak valid".to_string())?;
  let blob = B64
    .decode(encoded.trim())
    .map_err(|_| "Data kunci lokal rusak".to_string())?;
  if blob.len() <= 12 {
    return Err("Data kunci lokal rusak".to_string());
  }
  let (nonce_bytes, ciphertext) = blob.split_at(12);
  let cipher = Aes256Gcm::new_from_slice(key.as_bytes())
    .map_err(|_| "Gagal menginisialisasi dekriptor penyimpanan kunci".to_string())?;
  let plaintext = cipher
    .decrypt(
      Nonce::from_slice(nonce_bytes),
      Payload {
        msg: ciphertext,
        aad: aad.as_bytes(),
      },
    )
    .map_err(|_| "Dekripsi kunci lokal gagal (kunci tidak cocok atau data rusak)".to_string())?;
  String::from_utf8(plaintext).map_err(|_| "Isi kunci lokal tidak valid".to_string())
}

/// Visit every secret string field in the store with a stable AAD path.
/// The callback receives (aad, &mut value).
fn visit_secret_fields(
  store: &mut AccountsStoreFile,
  f: &mut dyn FnMut(&str, &mut String),
) {
  let settings = &mut store.settings;
  f("settings.webdav.password", &mut settings.webdav.password);
  f("settings.webdav.authToken", &mut settings.webdav.auth_token);
  f(
    "settings.webdav.syncPassphrase",
    &mut settings.webdav.sync_passphrase,
  );
  f(
    "settings.browserBridge.token",
    &mut settings.browser_bridge.token,
  );
  f("settings.localMcp.token", &mut settings.local_mcp.token);
  if let Some(manual_url) = settings.relay_proxy.manual_url.as_mut() {
    f("settings.relayProxy.manualUrl", manual_url);
  }
  for channel in &mut settings.im_channels {
    f(
      &format!("settings.imChannels.{}.wechatBotToken", channel.id),
      &mut channel.wechat_bot_token,
    );
    f(
      &format!("settings.imChannels.{}.qqClientSecret", channel.id),
      &mut channel.qq_client_secret,
    );
  }
  for server in &mut settings.mcp_servers {
    f(
      &format!("settings.mcpServers.{}.bearerToken", server.id),
      &mut server.bearer_token,
    );
  }
  for account in &mut store.accounts {
    if let Some(proxy_url) = account.proxy_url.as_mut() {
      f(
        &format!(
          "accounts.{}:{}.proxyUrl",
          account.provider_id.as_str(),
          account.uuid
        ),
        proxy_url,
      );
    }
  }
  for agent in &mut store.external_agents {
    f(&format!("externalAgents.{}.apiKey", agent.id), &mut agent.api_key);
  }
  for pool in &mut store.proxy_pools {
    if let Some(subscription_url) = pool.subscription_url.as_mut() {
      f(
        &format!("proxyPools.{}.subscriptionUrl", pool.id),
        subscription_url,
      );
    }
    for (index, proxy) in pool.proxies.iter_mut().enumerate() {
      f(&format!("proxyPools.{}.proxies.{index}", pool.id), proxy);
    }
  }
}

/// Subscription node outbounds are JSON values that embed credentials
/// (password/uuid/auth). At rest the whole outbound object is replaced by an
/// encrypted JSON string; in memory it is always the original object.
fn visit_node_outbounds(
  store: &mut AccountsStoreFile,
  f: &mut dyn FnMut(&str, &mut serde_json::Value),
) {
  for pool in &mut store.proxy_pools {
    for node in &mut pool.subscription_nodes {
      f(
        &format!("proxyPools.{}.nodes.{}.outbound", pool.id, node.id),
        &mut node.outbound,
      );
    }
  }
}

/// Encrypt all secret fields in place (persistence boundary).
/// Returns the number of fields encrypted. The mask sentinel is never
/// persisted as a secret: it is cleared with a warning, which means a
/// frontend save path forgot to resolve it.
pub fn encrypt_store_secrets(
  store: &mut AccountsStoreFile,
  key: &SecretKey,
) -> Result<usize, String> {
  let mut count = 0usize;
  let mut error: Option<String> = None;
  visit_secret_fields(store, &mut |aad, value| {
    if error.is_some() || value.is_empty() || is_encrypted_value(value) {
      return;
    }
    if is_masked_secret(value) {
      crate::log_line!("[secure-storage] masked sentinel reached persistence for {aad}; clearing");
      value.clear();
      return;
    }
    match encrypt_value(key, aad, value) {
      Ok(encrypted) => {
        *value = encrypted;
        count += 1;
      }
      Err(err) => error = Some(err),
    }
  });
  if let Some(err) = error {
    return Err(err);
  }
  visit_node_outbounds(store, &mut |aad, outbound| {
    if error.is_some() {
      return;
    }
    if let serde_json::Value::String(raw) = outbound {
      if is_encrypted_value(raw) {
        return;
      }
    }
    let Ok(json) = serde_json::to_string(outbound) else {
      return;
    };
    match encrypt_value(key, aad, &json) {
      Ok(encrypted) => {
        *outbound = serde_json::Value::String(encrypted);
        count += 1;
      }
      Err(err) => error = Some(err),
    }
  });
  if let Some(err) = error {
    return Err(err);
  }
  Ok(count)
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct DecryptReport {
  /// Fields that were stored as legacy plaintext (migration needed).
  pub plaintext_fields: usize,
  /// Fields successfully decrypted from ciphertext.
  pub decrypted_fields: usize,
  /// Fields that could not be decrypted and were cleared.
  pub failed_fields: usize,
}

/// Decrypt all secret fields in place after loading. Legacy plaintext is
/// left untouched and counted so the caller can re-persist (encrypting it)
/// and delete legacy backups. Undecryptable fields are cleared and counted
/// so the caller can warn the user to re-enter those secrets; account
/// records and WebView profile cookies are never affected.
pub fn decrypt_store_secrets(
  store: &mut AccountsStoreFile,
  key: &SecretKey,
) -> DecryptReport {
  let mut report = DecryptReport::default();
  visit_secret_fields(store, &mut |aad, value| {
    if value.is_empty() {
      return;
    }
    if !is_encrypted_value(value) {
      report.plaintext_fields += 1;
      return;
    }
    match decrypt_value(key, aad, value) {
      Ok(plaintext) => {
        *value = plaintext;
        report.decrypted_fields += 1;
      }
      Err(_) => {
        value.clear();
        report.failed_fields += 1;
      }
    }
  });
  visit_node_outbounds(store, &mut |aad, outbound| {
    let serde_json::Value::String(raw) = outbound else {
      // Object form: legacy plaintext outbound.
      report.plaintext_fields += 1;
      return;
    };
    if !is_encrypted_value(raw) {
      report.plaintext_fields += 1;
      return;
    }
    match decrypt_value(key, aad, raw)
      .and_then(|json| {
        serde_json::from_str::<serde_json::Value>(&json)
          .map_err(|_| "Data node langganan tidak valid".to_string())
      }) {
      Ok(restored) => {
        *outbound = restored;
        report.decrypted_fields += 1;
      }
      Err(_) => {
        *outbound = serde_json::Value::Object(Default::default());
        report.failed_fields += 1;
      }
    }
  });
  report
}

/// Mask credentials embedded in a URL (userinfo + query values + fragment)
/// while keeping scheme/host/port/path visible for display and editing.
pub fn mask_url_credentials(raw: &str) -> String {
  let trimmed = raw.trim();
  if trimmed.is_empty() {
    return String::new();
  }
  let Ok(parsed) = url::Url::parse(trimmed) else {
    // Not a parseable URL (e.g. host:port:user:pass proxy shorthand):
    // fall back to full masking if it looks credential-bearing.
    if trimmed.contains('@') || trimmed.matches(':').count() >= 3 {
      return MASKED_SECRET.to_string();
    }
    return trimmed.to_string();
  };
  let has_userinfo = !parsed.username().is_empty() || parsed.password().is_some();
  let has_query = parsed.query().is_some_and(|q| !q.is_empty());
  let has_fragment = parsed.fragment().is_some_and(|f| !f.is_empty());
  if !has_userinfo && !has_query && !has_fragment {
    return trimmed.to_string();
  }
  let mut out = String::new();
  out.push_str(parsed.scheme());
  out.push_str("://");
  if has_userinfo {
    out.push_str(MASKED_SECRET);
    out.push('@');
  }
  if let Some(host) = parsed.host_str() {
    if host.contains(':') && !host.starts_with('[') {
      out.push('[');
      out.push_str(host);
      out.push(']');
    } else {
      out.push_str(host);
    }
  }
  if let Some(port) = parsed.port() {
    out.push_str(&format!(":{port}"));
  }
  out.push_str(parsed.path());
  if has_query {
    let masked_query = parsed
      .query()
      .unwrap_or_default()
      .split('&')
      .map(|pair| match pair.split_once('=') {
        Some((name, _)) => format!("{name}={MASKED_SECRET}"),
        None => pair.to_string(),
      })
      .collect::<Vec<_>>()
      .join("&");
    out.push('?');
    out.push_str(&masked_query);
  }
  if has_fragment {
    out.push('#');
    out.push_str(MASKED_SECRET);
  }
  out
}

/// Resolve a URL coming back from the frontend: if it equals the masked
/// form of the stored URL, the user did not change the credentials.
pub fn resolve_url_input(input: &str, stored: &str) -> String {
  if !stored.is_empty() && input.trim() == mask_url_credentials(stored) {
    stored.to_string()
  } else {
    input.to_string()
  }
}

fn is_sensitive_json_key(key: &str) -> bool {
  let lower = key.to_ascii_lowercase();
  [
    "password",
    "passwd",
    "secret",
    "token",
    "uuid",
    "private",
    "preshared",
    "pre_shared",
    "auth",
  ]
  .iter()
  .any(|needle| lower.contains(needle))
}

/// Recursively mask credential-looking string values in a JSON value
/// (subscription node outbound) for snapshot display.
pub fn mask_json_secrets(value: &mut serde_json::Value) {
  match value {
    serde_json::Value::Object(map) => {
      for (key, entry) in map.iter_mut() {
        if is_sensitive_json_key(key) {
          if let serde_json::Value::String(raw) = entry {
            if !raw.is_empty() {
              *raw = MASKED_SECRET.to_string();
              continue;
            }
          }
        }
        mask_json_secrets(entry);
      }
    }
    serde_json::Value::Array(items) => {
      for item in items {
        mask_json_secrets(item);
      }
    }
    _ => {}
  }
}

/// Restore masked values in `incoming` from `existing` (parallel walk):
/// a sentinel in the incoming value means "unchanged".
pub fn restore_masked_json_secrets(
  incoming: &mut serde_json::Value,
  existing: &serde_json::Value,
) {
  match (incoming, existing) {
    (serde_json::Value::Object(in_map), serde_json::Value::Object(ex_map)) => {
      for (key, entry) in in_map.iter_mut() {
        if let Some(existing_entry) = ex_map.get(key) {
          restore_masked_json_secrets(entry, existing_entry);
        }
      }
    }
    (serde_json::Value::Array(in_items), serde_json::Value::Array(ex_items)) => {
      for (entry, existing_entry) in in_items.iter_mut().zip(ex_items.iter()) {
        restore_masked_json_secrets(entry, existing_entry);
      }
    }
    (serde_json::Value::String(raw), existing_value) => {
      if is_masked_secret(raw) {
        *raw = match existing_value {
          serde_json::Value::String(existing_raw) => existing_raw.clone(),
          other => other.to_string(),
        };
      }
    }
    _ => {}
  }
}

/// Mask every secret in the snapshot-bound clones (S2). Operates on the
/// already-cloned snapshot fields, never on the live store.
pub fn mask_snapshot_secrets(
  settings: &mut crate::storage::AppSettings,
  accounts: &mut [crate::storage::AccountRecord],
  external_agents: &mut [crate::storage::ExternalAgentRecord],
  proxy_pools: &mut [crate::storage::ProxyPool],
) {
  settings.webdav.password = mask_secret(&settings.webdav.password);
  settings.webdav.auth_token = mask_secret(&settings.webdav.auth_token);
  settings.webdav.sync_passphrase = mask_secret(&settings.webdav.sync_passphrase);
  settings.webdav.url = mask_url_credentials(&settings.webdav.url);
  settings.browser_bridge.token = mask_secret(&settings.browser_bridge.token);
  settings.local_mcp.token = mask_secret(&settings.local_mcp.token);
  if let Some(manual_url) = settings.relay_proxy.manual_url.as_mut() {
    *manual_url = mask_url_credentials(manual_url);
  }
  for channel in &mut settings.im_channels {
    channel.wechat_bot_token = mask_secret(&channel.wechat_bot_token);
    channel.qq_client_secret = mask_secret(&channel.qq_client_secret);
  }
  for server in &mut settings.mcp_servers {
    server.bearer_token = mask_secret(&server.bearer_token);
    server.url = mask_url_credentials(&server.url);
  }
  for account in accounts.iter_mut() {
    if let Some(proxy_url) = account.proxy_url.as_mut() {
      *proxy_url = mask_url_credentials(proxy_url);
    }
  }
  for agent in external_agents.iter_mut() {
    agent.api_key = mask_secret(&agent.api_key);
    agent.base_url = mask_url_credentials(&agent.base_url);
  }
  for pool in proxy_pools.iter_mut() {
    if let Some(subscription_url) = pool.subscription_url.as_mut() {
      // Subscription URLs commonly carry the token in the path; mask fully.
      *subscription_url = mask_secret(subscription_url);
    }
    for proxy in &mut pool.proxies {
      *proxy = mask_url_credentials(proxy);
    }
    for node in &mut pool.subscription_nodes {
      mask_json_secrets(&mut node.outbound);
    }
  }
}

fn write_private_file(path: &Path, bytes: &[u8]) -> Result<(), String> {
  if let Some(parent) = path.parent() {
    fs::create_dir_all(parent).map_err(|e| format!("Gagal membuat direktori data aplikasi: {e}"))?;
  }
  let tmp = path.with_extension("tmp");
  fs::write(&tmp, bytes).map_err(|e| format!("Gagal menulis file kunci: {e}"))?;
  #[cfg(unix)]
  {
    use std::os::unix::fs::PermissionsExt;
    let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
  }
  fs::rename(&tmp, path).map_err(|e| format!("Gagal menyimpan file kunci: {e}"))?;
  #[cfg(unix)]
  {
    use std::os::unix::fs::PermissionsExt;
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
  }
  Ok(())
}

/// Desktop fallback: DEK in a 0600 file in the app data dir.
/// Weaker than a platform keystore; see module docs.
pub fn resolve_file_secret_key(app_data_dir: &Path) -> Result<SecretKey, String> {
  let path = app_data_dir.join(DEK_FILE);
  if let Ok(bytes) = fs::read(&path) {
    if bytes.len() == 32 {
      let mut key = [0u8; 32];
      key.copy_from_slice(&bytes);
      return Ok(SecretKey::from_bytes(key));
    }
    // Corrupt key file: preserve it for manual recovery, then regenerate.
    // Secrets encrypted under the old key will fail to decrypt and be
    // cleared with a user-visible notice; accounts/cookies are unaffected.
    let backup = app_data_dir.join(format!(
      "{DEK_FILE}.broken-{}",
      crate::storage::now_ms() / 1000
    ));
    let _ = fs::rename(&path, &backup);
    crate::log_line!("[secure-storage] corrupt {DEK_FILE} moved aside; generating a new key");
  }
  let key = SecretKey::generate();
  write_private_file(&path, key.as_bytes())?;
  Ok(key)
}

pub fn wrapped_dek_path(app_data_dir: &Path) -> PathBuf {
  app_data_dir.join(WRAPPED_DEK_FILE)
}

/// Android: resolve the DEK through the Keystore-backed wrap/unwrap plugin
/// methods. `wrap`/`unwrap` take/return base64 strings.
/// Returns (key, optional user-visible notice).
#[cfg(target_os = "android")]
pub fn resolve_android_secret_key(
  app: &tauri::AppHandle,
  app_data_dir: &Path,
) -> (SecretKey, Option<String>) {
  let wrapped_path = wrapped_dek_path(app_data_dir);
  if let Ok(wrapped) = fs::read_to_string(&wrapped_path) {
    let wrapped = wrapped.trim().to_string();
    if !wrapped.is_empty() {
      match crate::platform::mobile::unwrap_secret_key(app, &wrapped)
        .and_then(|key_b64| {
          B64
            .decode(key_b64.trim())
            .map_err(|_| "Hasil pembukaan kunci rusak".to_string())
        }) {
        Ok(bytes) if bytes.len() == 32 => {
          let mut key = [0u8; 32];
          key.copy_from_slice(&bytes);
          return (SecretKey::from_bytes(key), None);
        }
        Ok(_) => {
          crate::log_line!("[secure-storage] unwrapped DEK has unexpected length");
        }
        Err(err) => {
          crate::log_line!("[secure-storage] Android Keystore unwrap failed: {err}");
        }
      }
      // Unwrap failed (e.g. Keystore key invalidated). Preserve the wrapped
      // blob for manual recovery and generate a fresh DEK; previously
      // encrypted secrets will be cleared with a notice, but account
      // records and login profiles stay intact.
      let backup = app_data_dir.join(format!(
        "{WRAPPED_DEK_FILE}.broken-{}",
        crate::storage::now_ms() / 1000
      ));
      let _ = fs::rename(&wrapped_path, &backup);
      let (key, _) = generate_and_wrap_android_key(app, app_data_dir);
      return (
        key,
        Some(
          "Penyimpanan kunci lokal tidak dapat dibuka (Android Keystore); kata sandi/token sinkronisasi yang tersimpan perlu diisi ulang; akun dan status masuk tidak terpengaruh"
            .to_string(),
        ),
      );
    }
  }
  generate_and_wrap_android_key(app, app_data_dir)
}

#[cfg(target_os = "android")]
fn generate_and_wrap_android_key(
  app: &tauri::AppHandle,
  app_data_dir: &Path,
) -> (SecretKey, Option<String>) {
  let key = SecretKey::generate();
  let key_b64 = B64.encode(key.as_bytes());
  match crate::platform::mobile::wrap_secret_key(app, &key_b64) {
    Ok(wrapped) => {
      if let Err(err) = write_private_file(&wrapped_dek_path(app_data_dir), wrapped.as_bytes()) {
        crate::log_line!("[secure-storage] failed to store wrapped DEK: {err}");
        return (
          key,
          Some("Inisialisasi penyimpanan kunci lokal gagal; kata sandi/token sinkronisasi mungkin tidak tersimpan melewati mulai ulang".to_string()),
        );
      }
      (key, None)
    }
    Err(err) => {
      crate::log_line!("[secure-storage] Android Keystore wrap failed: {err}");
      (
        key,
        Some("Inisialisasi penyimpanan kunci lokal gagal (Android Keystore); kata sandi/token sinkronisasi mungkin tidak tersimpan melewati mulai ulang".to_string()),
      )
    }
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::storage::{AccountsStoreFile, ExternalAgentKind, ExternalAgentRecord, ProxyPool, SubscriptionNode};

  fn sample_store() -> AccountsStoreFile {
    let mut store = AccountsStoreFile::default();
    store.settings.webdav.password = "webdav-pass".to_string();
    store.settings.webdav.auth_token = "sync-token".to_string();
    store.settings.webdav.sync_passphrase = "correct horse battery".to_string();
    store.settings.browser_bridge.token = "bridge-token".to_string();
    store.settings.local_mcp.token = "mcp-token".to_string();
    store.external_agents.push(ExternalAgentRecord {
      id: "11111111-1111-4111-8111-111111111111".to_string(),
      kind: ExternalAgentKind::OpenaiApi,
      name: "agent".to_string(),
      base_url: "https://api.example.com".to_string(),
      api_key: "sk-test-key".to_string(),
      model: "m".to_string(),
      command: String::new(),
      args: Vec::new(),
      workdir: None,
      created_at_ms: 0,
      provider_preset: String::new(),
      supports_vision: false,
      enable_computer_use: false,
      host_device_id: None,
      host_device_name: None,
    });
    store.proxy_pools.push(ProxyPool {
      id: "pool-1".to_string(),
      name: "pool".to_string(),
      proxies: vec!["http://user:pass@127.0.0.1:8080".to_string()],
      timezone: None,
      subscription_url: Some("https://sub.example.com/token-abc".to_string()),
      node_filter: None,
      subscription_nodes: vec![SubscriptionNode {
        id: "node-1".to_string(),
        name: "node".to_string(),
        protocol: "vless".to_string(),
        server: "example.com".to_string(),
        port: 443,
        outbound: serde_json::json!({"type": "vless", "uuid": "secret-uuid", "server": "example.com"}),
        enabled: true,
      }],
      subscription_updated_at_ms: None,
      bypass_tun: true,
      dynamic_rotating: false,
      updated_at_ms: 0,
    });
    store
  }

  #[test]
  fn encrypt_decrypt_roundtrip_hides_secrets_at_rest() {
    let key = SecretKey::from_bytes([7u8; 32]);
    let mut store = sample_store();
    let count = encrypt_store_secrets(&mut store, &key).unwrap();
    assert!(count >= 8);
    let serialized = serde_json::to_string(&store).unwrap();
    for secret in [
      "webdav-pass",
      "sync-token",
      "correct horse battery",
      "bridge-token",
      "mcp-token",
      "sk-test-key",
      "user:pass",
      "token-abc",
      "secret-uuid",
    ] {
      assert!(!serialized.contains(secret), "leaked {secret}");
    }
    let report = decrypt_store_secrets(&mut store, &key);
    assert_eq!(report.failed_fields, 0);
    assert_eq!(report.plaintext_fields, 0);
    assert_eq!(store.settings.webdav.password, "webdav-pass");
    assert_eq!(store.external_agents[0].api_key, "sk-test-key");
    assert_eq!(
      store.proxy_pools[0].subscription_nodes[0].outbound["uuid"],
      "secret-uuid"
    );
  }

  #[test]
  fn legacy_plaintext_is_reported_for_migration() {
    let key = SecretKey::from_bytes([7u8; 32]);
    let mut store = sample_store();
    let report = decrypt_store_secrets(&mut store, &key);
    assert!(report.plaintext_fields >= 8);
    assert_eq!(report.failed_fields, 0);
    // Values untouched so the app keeps working before re-persist.
    assert_eq!(store.settings.webdav.sync_passphrase, "correct horse battery");
  }

  #[test]
  fn wrong_key_clears_secrets_but_keeps_records() {
    let key = SecretKey::from_bytes([7u8; 32]);
    let other = SecretKey::from_bytes([9u8; 32]);
    let mut store = sample_store();
    encrypt_store_secrets(&mut store, &key).unwrap();
    let report = decrypt_store_secrets(&mut store, &other);
    assert!(report.failed_fields >= 8);
    assert!(store.settings.webdav.password.is_empty());
    assert_eq!(store.external_agents.len(), 1);
    assert_eq!(store.proxy_pools.len(), 1);
  }

  #[test]
  fn masked_sentinel_is_never_persisted_as_secret() {
    let key = SecretKey::from_bytes([7u8; 32]);
    let mut store = AccountsStoreFile::default();
    store.settings.webdav.password = MASKED_SECRET.to_string();
    encrypt_store_secrets(&mut store, &key).unwrap();
    assert!(store.settings.webdav.password.is_empty());
  }

  #[test]
  fn masking_and_resolve_roundtrip() {
    assert_eq!(mask_secret(""), "");
    assert_eq!(mask_secret("abc"), MASKED_SECRET);
    assert_eq!(resolve_secret_input(MASKED_SECRET, "stored"), "stored");
    assert_eq!(resolve_secret_input("", "stored"), "");
    assert_eq!(resolve_secret_input("new", "stored"), "new");
  }

  #[test]
  fn url_masking_keeps_host_and_resolves_unchanged() {
    let stored = "http://user:pass@proxy.example.com:8080/path?token=abc#frag";
    let masked = mask_url_credentials(stored);
    assert!(!masked.contains("user"));
    assert!(!masked.contains("pass"));
    assert!(!masked.contains("abc"));
    assert!(masked.contains("proxy.example.com:8080"));
    assert_eq!(resolve_url_input(&masked, stored), stored);
    assert_eq!(
      resolve_url_input("http://other.example.com:3128", stored),
      "http://other.example.com:3128"
    );
    assert_eq!(
      mask_url_credentials("https://example.com/plain"),
      "https://example.com/plain"
    );
  }

  #[test]
  fn json_mask_and_restore() {
    let existing = serde_json::json!({"uuid": "u-1", "server": "h", "tls": {"password": "p-1"}});
    let mut masked = existing.clone();
    mask_json_secrets(&mut masked);
    assert_eq!(masked["uuid"], MASKED_SECRET);
    assert_eq!(masked["tls"]["password"], MASKED_SECRET);
    assert_eq!(masked["server"], "h");
    restore_masked_json_secrets(&mut masked, &existing);
    assert_eq!(masked, existing);
  }

  #[test]
  fn file_key_fallback_roundtrip_and_permissions() {
    let dir = std::env::temp_dir().join(format!(
      "museaix-secure-test-{}",
      uuid::Uuid::new_v4().simple()
    ));
    fs::create_dir_all(&dir).unwrap();
    let key1 = resolve_file_secret_key(&dir).unwrap();
    let key2 = resolve_file_secret_key(&dir).unwrap();
    assert_eq!(key1.as_bytes(), key2.as_bytes());
    #[cfg(unix)]
    {
      use std::os::unix::fs::PermissionsExt;
      let mode = fs::metadata(dir.join(DEK_FILE)).unwrap().permissions().mode();
      assert_eq!(mode & 0o777, 0o600);
    }
    let _ = fs::remove_dir_all(&dir);
  }
}
