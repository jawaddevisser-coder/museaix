use crate::browser_bridge::{constant_time_eq, generate_bridge_token};
use crate::desktop_tools::{classify_tool_risk, desktop_tool_schemas, execute_desktop_tool, DesktopToolRisk};
use crate::session_manager::SessionManager;
use crate::storage::{
  default_local_mcp_port, ComputerUseApprovalMode, LocalMcpServerConfig, LocalMcpStatus,
  McpDiscoveredToolInfo, McpServerConfig, McpTransportKind,
};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;

#[derive(Debug, Clone)]
pub struct DiscoveredMcpBinding {
  pub server: McpServerConfig,
  pub remote_name: String,
}

fn sanitize_ident_segment(raw: &str) -> String {
  let mut out = String::with_capacity(raw.len());
  for ch in raw.chars() {
    if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' {
      out.push(ch);
    } else {
      out.push('_');
    }
  }
  let trimmed = out.trim_matches('_');
  if trimmed.is_empty() {
    "item".to_string()
  } else {
    trimmed.to_string()
  }
}

pub fn build_namespaced_tool_name(
  server_id: &str,
  tool_name: &str,
  used: &mut HashMap<String, DiscoveredMcpBinding>,
) -> String {
  let sid: String = sanitize_ident_segment(server_id).chars().take(18).collect();
  let tname: String = sanitize_ident_segment(tool_name).chars().take(34).collect();
  let base = format!("mcp__{sid}__{tname}");
  if !used.contains_key(&base) {
    return base;
  }
  for idx in 2..=99 {
    let cand = format!("{base}_{idx}");
    if cand.len() <= 64 && !used.contains_key(&cand) {
      return cand;
    }
  }
  format!("mcp_{}", used.len() + 1)
}

fn parse_sse_or_json_rpc(raw_body: &str, expected_id: u64) -> Result<Value, String> {
  let trimmed = raw_body.trim();
  if trimmed.is_empty() {
    return Err("Respons HTTP MCP kosong".to_string());
  }
  if let Ok(val) = serde_json::from_str::<Value>(trimmed) {
    return Ok(val);
  }
  let mut candidate: Option<Value> = None;
  for line in trimmed.lines() {
    let l = line.trim();
    if let Some(data) = l.strip_prefix("data:") {
      let json_str = data.trim();
      if json_str.is_empty() || json_str == "[DONE]" {
        continue;
      }
      if let Ok(val) = serde_json::from_str::<Value>(json_str) {
        if val.get("id").and_then(|v| v.as_u64()) == Some(expected_id) {
          return Ok(val);
        }
        candidate = Some(val);
      }
    }
  }
  candidate.ok_or_else(|| "Tidak dapat mengurai JSON respons HTTP MCP".to_string())
}

fn extract_jsonrpc_result(resp: Value) -> Result<Value, String> {
  if let Some(err) = resp.get("error") {
    let msg = err
      .get("message")
      .and_then(|v| v.as_str())
      .unwrap_or("MCP server error");
    let code = err.get("code").and_then(|v| v.as_i64()).unwrap_or(-1);
    return Err(format!("Kesalahan MCP ({code}): {msg}"));
  }
  Ok(resp.get("result").cloned().unwrap_or(Value::Null))
}

fn format_mcp_call_result_text(result: &Value) -> String {
  if let Some(arr) = result.get("content").and_then(|v| v.as_array()) {
    let parts: Vec<String> = arr
      .iter()
      .filter_map(|item| {
        let kind = item.get("type").and_then(|v| v.as_str()).unwrap_or("text");
        if kind == "text" {
          item.get("text").and_then(|v| v.as_str()).map(ToString::to_string)
        } else {
          Some(item.to_string())
        }
      })
      .collect();
    if !parts.is_empty() {
      let joined = parts.join("\n");
      if result.get("isError").and_then(|v| v.as_bool()) == Some(true) {
        return format!("ERROR: {joined}");
      }
      return joined;
    }
  }
  serde_json::to_string_pretty(result).unwrap_or_else(|_| result.to_string())
}

fn stdio_jsonrpc_exchange(
  cfg: &McpServerConfig,
  method: &str,
  params: Value,
) -> Result<Value, String> {
  let cmd = cfg.command.trim();
  if cmd.is_empty() {
    return Err("Perintah MCP stdio tidak boleh kosong".to_string());
  }
  let mut command = Command::new(cmd);
  command
    .args(&cfg.args)
    .stdin(Stdio::piped())
    .stdout(Stdio::piped())
    .stderr(Stdio::null());
  #[cfg(windows)]
  {
    use std::os::windows::process::CommandExt;
    command.creation_flags(0x08000000);
  }
  let mut child = command
    .spawn()
    .map_err(|e| format!("Gagal memulai proses MCP “{cmd}”: {e}"))?;

  let mut stdin = child
    .stdin
    .take()
    .ok_or_else(|| "Tidak dapat membuka stdin MCP".to_string())?;
  let stdout = child
    .stdout
    .take()
    .ok_or_else(|| "Tidak dapat membuka stdout MCP".to_string())?;

  let init_req = json!({
    "jsonrpc": "2.0",
    "id": 1,
    "method": "initialize",
    "params": {
      "protocolVersion": "2024-11-05",
      "capabilities": {},
      "clientInfo": { "name": "diehao", "version": env!("CARGO_PKG_VERSION") }
    }
  });
  let notify_init = json!({
    "jsonrpc": "2.0",
    "method": "notifications/initialized"
  });
  let call_req = json!({
    "jsonrpc": "2.0",
    "id": 2,
    "method": method,
    "params": params
  });

  let (line_tx, line_rx) = std::sync::mpsc::channel::<Result<String, String>>();
  std::thread::spawn(move || {
    let mut reader = BufReader::new(stdout);
    let mut line = String::new();
    loop {
      line.clear();
      match reader.read_line(&mut line) {
        Ok(0) => break,
        Ok(_) => {
          if line_tx.send(Ok(line.clone())).is_err() {
            break;
          }
        }
        Err(e) => {
          let _ = line_tx.send(Err(e.to_string()));
          break;
        }
      }
    }
  });

  let write_msg = |st: &mut std::process::ChildStdin, val: &Value| -> Result<(), String> {
    let s = serde_json::to_string(val).map_err(|e| e.to_string())?;
    st.write_all(s.as_bytes()).map_err(|e| e.to_string())?;
    st.write_all(b"\n").map_err(|e| e.to_string())?;
    st.flush().map_err(|e| e.to_string())
  };

  let wait_for_id = |target_id: u64, deadline: std::time::Instant| -> Result<Value, String> {
    loop {
      let now = std::time::Instant::now();
      if now >= deadline {
        return Err(format!("Waktu tunggu respons MCP habis (method={method})"));
      }
      let rem = deadline.saturating_duration_since(now);
      let line = line_rx
        .recv_timeout(rem)
        .map_err(|_| format!("Waktu tunggu respons MCP habis (method={method})"))??;
      let t = line.trim();
      if t.is_empty() {
        continue;
      }
      if let Ok(val) = serde_json::from_str::<Value>(t) {
        if val.get("id").and_then(|v| v.as_u64()) == Some(target_id) {
          return Ok(val);
        }
      }
    }
  };

  let deadline = std::time::Instant::now() + Duration::from_secs(18);
  let res = (|| {
    write_msg(&mut stdin, &init_req).map_err(|e| format!("Gagal menulis MCP initialize: {e}"))?;
    let init_resp = wait_for_id(1, deadline)?;
    let _ = extract_jsonrpc_result(init_resp)?;
    write_msg(&mut stdin, &notify_init).map_err(|e| format!("Gagal mengirim MCP initialized: {e}"))?;
    write_msg(&mut stdin, &call_req).map_err(|e| format!("Gagal mengirim MCP {method}: {e}"))?;
    let resp = wait_for_id(2, deadline)?;
    extract_jsonrpc_result(resp)
  })();

  drop(stdin);
  let _ = child.kill();
  let _ = child.wait();
  res
}

async fn http_jsonrpc_exchange(
  cfg: &McpServerConfig,
  method: &str,
  params: Value,
) -> Result<Value, String> {
  let url = cfg.url.trim();
  if url.is_empty() {
    return Err("URL MCP HTTP tidak boleh kosong".to_string());
  }
  let client = crate::platform::new_reqwest_client_builder()
    .connect_timeout(Duration::from_secs(8))
    .timeout(Duration::from_secs(20))
    .build()
    .map_err(|e| format!("Gagal menginisialisasi klien MCP HTTP: {e}"))?;

  let send_rpc = |rpc_body: Value, session_id: Option<&str>| {
    let mut req = client
      .post(url)
      .header(reqwest::header::CONTENT_TYPE, "application/json")
      .header(reqwest::header::ACCEPT, "application/json, text/event-stream");
    if !cfg.bearer_token.trim().is_empty() {
      req = req.bearer_auth(cfg.bearer_token.trim());
    }
    if let Some(sid) = session_id {
      if !sid.is_empty() {
        req = req.header("Mcp-Session-Id", sid);
      }
    }
    req.json(&rpc_body)
  };

  let init_resp = send_rpc(
    json!({
      "jsonrpc": "2.0",
      "id": 1,
      "method": "initialize",
      "params": {
        "protocolVersion": "2024-11-05",
        "capabilities": {},
        "clientInfo": { "name": "diehao", "version": env!("CARGO_PKG_VERSION") }
      }
    }),
    None,
  )
  .send()
  .await
  .map_err(|e| format!("Gagal menginisialisasi sesi MCP HTTP: {e}"))?;
  let init_status = init_resp.status();
  let session_id = init_resp
    .headers()
    .get("mcp-session-id")
    .and_then(|v| v.to_str().ok())
    .map(|s| s.trim().to_string())
    .filter(|s| !s.is_empty());
  if !init_status.is_success() {
    let err_body = init_resp.text().await.unwrap_or_default();
    return Err(format!("MCP HTTP initialize {init_status}: {err_body}"));
  }
  let _ = send_rpc(
    json!({
      "jsonrpc": "2.0",
      "method": "notifications/initialized",
      "params": {}
    }),
    session_id.as_deref(),
  )
  .send()
  .await;

  let resp = send_rpc(
    json!({
      "jsonrpc": "2.0",
      "id": 2,
      "method": method,
      "params": params
    }),
    session_id.as_deref(),
  )
  .send()
  .await
  .map_err(|e| format!("Gagal meminta layanan MCP HTTP: {e}"))?;

  let status = resp.status();
  let text = resp
    .text()
    .await
    .map_err(|e| format!("Gagal membaca respons MCP HTTP: {e}"))?;
  if !status.is_success() {
    return Err(format!("MCP HTTP {status}: {text}"));
  }
  let parsed = parse_sse_or_json_rpc(&text, 2)?;
  extract_jsonrpc_result(parsed)
}

async fn mcp_jsonrpc_call(
  cfg: &McpServerConfig,
  method: &str,
  params: Value,
) -> Result<Value, String> {
  match cfg.transport {
    McpTransportKind::Stdio => {
      let cfg_owned = cfg.clone();
      let m_owned = method.to_string();
      tokio::task::spawn_blocking(move || stdio_jsonrpc_exchange(&cfg_owned, &m_owned, params))
        .await
        .map_err(|e| format!("Eksekusi MCP stdio mengalami kesalahan: {e}"))?
    }
    McpTransportKind::Http => http_jsonrpc_exchange(cfg, method, params).await,
  }
}

pub async fn list_server_tools(cfg: &McpServerConfig) -> Result<Vec<McpDiscoveredToolInfo>, String> {
  let result = mcp_jsonrpc_call(cfg, "tools/list", json!({})).await?;
  let raw_tools = result
    .get("tools")
    .and_then(|v| v.as_array())
    .cloned()
    .unwrap_or_default();
  Ok(
    raw_tools
      .into_iter()
      .filter_map(|t| {
        let name = t.get("name").and_then(|v| v.as_str())?.trim().to_string();
        if name.is_empty() {
          return None;
        }
        let description = t
          .get("description")
          .and_then(|v| v.as_str())
          .unwrap_or("")
          .to_string();
        Some(McpDiscoveredToolInfo { name, description })
      })
      .collect(),
  )
}

async fn discover_server_full_tools(
  cfg: &McpServerConfig,
) -> Result<Vec<(String, String, Value)>, String> {
  let result = tokio::time::timeout(
    Duration::from_secs(5),
    mcp_jsonrpc_call(cfg, "tools/list", json!({})),
  )
  .await
  .map_err(|_| format!("Koneksi ke MCP “{}” kehabisan waktu", cfg.name))??;
  let raw_tools = result
    .get("tools")
    .and_then(|v| v.as_array())
    .cloned()
    .unwrap_or_default();
  Ok(
    raw_tools
      .into_iter()
      .filter_map(|t| {
        let name = t.get("name").and_then(|v| v.as_str())?.trim().to_string();
        if name.is_empty() {
          return None;
        }
        let desc = t
          .get("description")
          .and_then(|v| v.as_str())
          .unwrap_or("")
          .to_string();
        let schema = t
          .get("inputSchema")
          .cloned()
          .unwrap_or_else(|| json!({ "type": "object", "properties": {} }));
        Some((name, desc, schema))
      })
      .collect(),
  )
}

pub async fn discover_enabled_mcp_tools(
  servers: &[McpServerConfig],
) -> (Vec<Value>, HashMap<String, DiscoveredMcpBinding>) {
  let enabled: Vec<McpServerConfig> = servers.iter().filter(|s| s.enabled).cloned().collect();
  if enabled.is_empty() {
    return (Vec::new(), HashMap::new());
  }
  let mut handles = Vec::with_capacity(enabled.len());
  for srv in enabled {
    handles.push(tokio::spawn(async move {
      let res = discover_server_full_tools(&srv).await;
      (srv, res)
    }));
  }
  let mut schemas = Vec::new();
  let mut map: HashMap<String, DiscoveredMcpBinding> = HashMap::new();
  for h in handles {
    let Ok((srv, Ok(tools))) = h.await else {
      continue;
    };
    for (remote_name, description, input_schema) in tools {
      let exposed_name = build_namespaced_tool_name(&srv.id, &remote_name, &mut map);
      let safe_desc = if description.trim().is_empty() {
        format!("[MCP:{}] {}", srv.name, remote_name)
      } else {
        format!("[MCP:{}] {}", srv.name, description.trim())
      };
      let binding = DiscoveredMcpBinding {
        server: srv.clone(),
        remote_name,
      };
      schemas.push(json!({
        "type": "function",
        "function": {
          "name": exposed_name,
          "description": safe_desc,
          "parameters": input_schema,
        }
      }));
      map.insert(exposed_name, binding);
    }
  }
  (schemas, map)
}

pub async fn call_server_tool(
  cfg: &McpServerConfig,
  tool_name: &str,
  arguments: Value,
) -> Result<String, String> {
  let result = mcp_jsonrpc_call(
    cfg,
    "tools/call",
    json!({
      "name": tool_name,
      "arguments": arguments,
    }),
  )
  .await?;
  Ok(format_mcp_call_result_text(&result))
}

pub fn build_openai_tool_schemas_with_mcp(
  base_schemas: &[Value],
  mcp_schemas: &[Value],
) -> Vec<Value> {
  let mut combined = Vec::with_capacity(base_schemas.len() + mcp_schemas.len());
  combined.extend_from_slice(base_schemas);
  combined.extend_from_slice(mcp_schemas);
  combined
}

pub fn desktop_tools_to_mcp_list() -> Vec<Value> {
  desktop_tool_schemas()
    .into_iter()
    .filter_map(|item| {
      let fn_obj = item.get("function")?;
      let name = fn_obj.get("name")?.as_str()?;
      let description = fn_obj.get("description").and_then(|v| v.as_str()).unwrap_or("");
      let input_schema = fn_obj
        .get("parameters")
        .cloned()
        .unwrap_or_else(|| json!({ "type": "object", "properties": {} }));
      Some(json!({
        "name": name,
        "description": description,
        "inputSchema": input_schema,
      }))
    })
    .collect()
}

pub struct LocalMcpServerRuntime {
  config: StdMutex<LocalMcpServerConfig>,
  running: AtomicBool,
  last_error: StdMutex<Option<String>>,
  server_stop: StdMutex<Option<oneshot::Sender<()>>>,
  server_handle: tokio::sync::Mutex<Option<tauri::async_runtime::JoinHandle<()>>>,
  lifecycle_lock: tokio::sync::Mutex<()>,
}

impl LocalMcpServerRuntime {
  pub fn new(mut initial_cfg: LocalMcpServerConfig) -> Arc<Self> {
    if initial_cfg.port < 1024 {
      initial_cfg.port = default_local_mcp_port();
    }
    if initial_cfg.token.trim().is_empty() {
      initial_cfg.token = generate_bridge_token();
    }
    Arc::new(Self {
      config: StdMutex::new(initial_cfg),
      running: AtomicBool::new(false),
      last_error: StdMutex::new(None),
      server_stop: StdMutex::new(None),
      server_handle: tokio::sync::Mutex::new(None),
      lifecycle_lock: tokio::sync::Mutex::new(()),
    })
  }

  pub fn status(&self) -> LocalMcpStatus {
    let cfg = self.config.lock().map(|g| g.clone()).unwrap_or_default();
    let port = if cfg.port >= 1024 { cfg.port } else { default_local_mcp_port() };
    let last_error = self.last_error.lock().ok().and_then(|g| g.clone());
    LocalMcpStatus {
      supported: true,
      enabled: cfg.enabled,
      running: self.running.load(Ordering::SeqCst),
      port,
      token: cfg.token,
      endpoint: format!("http://127.0.0.1:{port}/mcp"),
      last_error,
    }
  }

  pub fn stop(&self) {
    if let Ok(mut stop_guard) = self.server_stop.lock() {
      if let Some(tx) = stop_guard.take() {
        let _ = tx.send(());
      }
    }
    self.running.store(false, Ordering::SeqCst);
  }

  pub async fn sync_with_config(
    self: &Arc<Self>,
    mgr: Arc<SessionManager>,
    mut next_cfg: LocalMcpServerConfig,
  ) {
    let _guard = self.lifecycle_lock.lock().await;
    self.stop();
    if let Some(prev) = self.server_handle.lock().await.take() {
      let _ = tokio::time::timeout(Duration::from_millis(600), prev).await;
    }
    if next_cfg.port < 1024 {
      next_cfg.port = default_local_mcp_port();
    }
    if next_cfg.token.trim().is_empty() {
      next_cfg.token = generate_bridge_token();
    }
    if let Ok(mut g) = self.config.lock() {
      *g = next_cfg.clone();
    }
    if let Ok(mut err_g) = self.last_error.lock() {
      *err_g = None;
    }
    if !next_cfg.enabled {
      return;
    }
    let bind_addr = format!("127.0.0.1:{}", next_cfg.port);
    let listener = match TcpListener::bind(&bind_addr).await {
      Ok(l) => l,
      Err(err) => {
        if let Ok(mut err_g) = self.last_error.lock() {
          *err_g = Some(format!("Gagal mengikat port MCP lokal {bind_addr}: {err}"));
        }
        return;
      }
    };

    let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
    if let Ok(mut sg) = self.server_stop.lock() {
      *sg = Some(stop_tx);
    }
    self.running.store(true, Ordering::SeqCst);
    let rt = Arc::clone(self);
    let expected_token = next_cfg.token.clone();
    let handle = tauri::async_runtime::spawn(async move {
      loop {
        tokio::select! {
          _ = &mut stop_rx => break,
          accepted = listener.accept() => {
            match accepted {
              Ok((stream, _)) => {
                let mgr_conn = Arc::clone(&mgr);
                let tok = expected_token.clone();
                tauri::async_runtime::spawn(async move {
                  let _ = handle_local_mcp_http(stream, mgr_conn, &tok).await;
                });
              }
              Err(err) => {
                if let Ok(mut err_g) = rt.last_error.lock() {
                  *err_g = Some(format!("Layanan MCP gagal menerima koneksi: {err}"));
                }
                break;
              }
            }
          }
        }
      }
      rt.running.store(false, Ordering::SeqCst);
    });
    *self.server_handle.lock().await = Some(handle);
  }
}

async fn write_http_response(
  stream: &mut TcpStream,
  status: &str,
  body: &str,
) -> Result<(), std::io::Error> {
  let bytes = body.as_bytes();
  let header = format!(
    "HTTP/1.1 {status}\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
    bytes.len()
  );
  stream.write_all(header.as_bytes()).await?;
  stream.write_all(bytes).await?;
  stream.flush().await
}

async fn read_http_request(stream: &mut TcpStream) -> Result<(String, HashMap<String, String>, Vec<u8>), String> {
  let mut buf = Vec::with_capacity(4096);
  let mut tmp = [0u8; 2048];
  let header_end = loop {
    if buf.len() > 262_144 {
      return Err("Header permintaan HTTP terlalu besar".to_string());
    }
    let n = tokio::time::timeout(Duration::from_secs(10), stream.read(&mut tmp))
      .await
      .map_err(|_| "Waktu baca permintaan HTTP habis".to_string())?
      .map_err(|e| e.to_string())?;
    if n == 0 {
      return Err("Koneksi telah ditutup".to_string());
    }
    buf.extend_from_slice(&tmp[..n]);
    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
      break pos;
    }
  };

  let head_str = String::from_utf8_lossy(&buf[..header_end]).to_string();
  let mut lines = head_str.lines();
  let req_line = lines.next().unwrap_or("").to_string();
  let mut headers = HashMap::new();
  for line in lines {
    if let Some((k, v)) = line.split_once(':') {
      headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
    }
  }
  let is_chunked = headers
    .get("transfer-encoding")
    .map(|v| {
      v.split(',')
        .any(|part| part.trim().eq_ignore_ascii_case("chunked"))
    })
    .unwrap_or(false);

  if is_chunked {
    let mut raw = buf[header_end + 4..].to_vec();
    let mut decoded = Vec::new();
    let mut pos = 0usize;
    loop {
      while raw[pos..].windows(2).position(|w| w == b"\r\n").is_none() {
        if raw.len() > 2 * 1024 * 1024 + 65_536 {
          return Err("Body permintaan terlalu besar".to_string());
        }
        let n = tokio::time::timeout(Duration::from_secs(10), stream.read(&mut tmp))
          .await
          .map_err(|_| "Waktu baca body permintaan HTTP habis".to_string())?
          .map_err(|e| e.to_string())?;
        if n == 0 {
          return Err("Body permintaan chunked belum berakhir sepenuhnya".to_string());
        }
        raw.extend_from_slice(&tmp[..n]);
      }
      let line_rel = raw[pos..].windows(2).position(|w| w == b"\r\n").unwrap();
      let size_line = String::from_utf8_lossy(&raw[pos..pos + line_rel]);
      let size_hex = size_line.split(';').next().unwrap_or("").trim();
      let chunk_len = usize::from_str_radix(size_hex, 16)
        .map_err(|_| "Panjang chunked tidak valid".to_string())?;
      pos += line_rel + 2;
      if chunk_len == 0 {
        break;
      }
      if decoded.len().saturating_add(chunk_len) > 2 * 1024 * 1024 {
        return Err("Body permintaan terlalu besar".to_string());
      }
      while raw.len() < pos + chunk_len + 2 {
        let n = tokio::time::timeout(Duration::from_secs(10), stream.read(&mut tmp))
          .await
          .map_err(|_| "Waktu baca body permintaan HTTP habis".to_string())?
          .map_err(|e| e.to_string())?;
        if n == 0 {
          return Err("Body permintaan chunked ditutup sebelum selesai".to_string());
        }
        raw.extend_from_slice(&tmp[..n]);
      }
      decoded.extend_from_slice(&raw[pos..pos + chunk_len]);
      pos += chunk_len + 2;
    }
    return Ok((req_line, headers, decoded));
  }

  let content_len: usize = headers
    .get("content-length")
    .and_then(|v| v.parse().ok())
    .unwrap_or(0);
  if content_len > 2 * 1024 * 1024 {
    return Err("Body permintaan terlalu besar".to_string());
  }
  let mut body = buf[header_end + 4..].to_vec();
  while body.len() < content_len {
    let n = tokio::time::timeout(Duration::from_secs(10), stream.read(&mut tmp))
      .await
      .map_err(|_| "Waktu baca body permintaan HTTP habis".to_string())?
      .map_err(|e| e.to_string())?;
    if n == 0 {
      break;
    }
    body.extend_from_slice(&tmp[..n]);
  }
  body.truncate(content_len);
  Ok((req_line, headers, body))
}

async fn handle_local_mcp_http(
  mut stream: TcpStream,
  mgr: Arc<SessionManager>,
  expected_token: &str,
) -> Result<(), String> {
  let (req_line, headers, body) = read_http_request(&mut stream).await?;
  let auth_header = headers.get("authorization").map(String::as_str).unwrap_or("");
  let presented_token = auth_header
    .strip_prefix("Bearer ")
    .or_else(|| auth_header.strip_prefix("bearer "))
    .map(str::trim)
    .unwrap_or("");
  if expected_token.is_empty() || !constant_time_eq(presented_token, expected_token) {
    let _ = write_http_response(&mut stream, "401 Unauthorized", r#"{"error":"unauthorized"}"#).await;
    return Ok(());
  }
  if req_line.starts_with("GET ") {
    let _ = write_http_response(
      &mut stream,
      "200 OK",
      &json!({ "ok": true, "server": "diehao-desktop", "protocol": "mcp-jsonrpc-2.0" }).to_string(),
    )
    .await;
    return Ok(());
  }
  let req: Value = match serde_json::from_slice(&body) {
    Ok(v) => v,
    Err(err) => {
      let _ = write_http_response(
        &mut stream,
        "400 Bad Request",
        &json!({ "jsonrpc": "2.0", "id": Value::Null, "error": { "code": -32700, "message": err.to_string() } }).to_string(),
      )
      .await;
      return Ok(());
    }
  };

  let id = req.get("id").cloned().unwrap_or(Value::Null);
  let method = req.get("method").and_then(|v| v.as_str()).unwrap_or("");
  let params = req.get("params").cloned().unwrap_or_else(|| json!({}));

  if method == "notifications/initialized" || id.is_null() {
    let _ = write_http_response(&mut stream, "202 Accepted", "{}").await;
    return Ok(());
  }

  let reply = match method {
    "initialize" => json!({
      "jsonrpc": "2.0",
      "id": id,
      "result": {
        "protocolVersion": "2024-11-05",
        "capabilities": { "tools": {} },
        "serverInfo": { "name": "diehao-desktop", "version": env!("CARGO_PKG_VERSION") }
      }
    }),
    "tools/list" => json!({
      "jsonrpc": "2.0",
      "id": id,
      "result": { "tools": desktop_tools_to_mcp_list() }
    }),
    "tools/call" => {
      let tool_name = params.get("name").and_then(|v| v.as_str()).unwrap_or("");
      let tool_args = params.get("arguments").cloned().unwrap_or_else(|| json!({}));
      let cu_settings = mgr.get_computer_use_settings().await;
      if !cu_settings.enabled {
        json!({
          "jsonrpc": "2.0",
          "id": id,
          "result": {
            "content": [{ "type": "text", "text": "Sakelar “Izinkan asisten AI mengontrol komputer ini” belum diaktifkan di MuseAIX." }],
            "isError": true
          }
        })
      } else if let Some(policy_err) = match (classify_tool_risk(tool_name, &tool_args), cu_settings.approval_mode) {
        (DesktopToolRisk::ReadOnly, _) => None,
        (_, ComputerUseApprovalMode::AlwaysAsk) => Some("Saluran MCP lokal berada dalam mode keamanan “Tanya setiap kali” dan hanya mengizinkan alat baca-saja. Sesuaikan kebijakan izin di pengaturan MuseAIX sebelum memanggil lagi."),
        (DesktopToolRisk::HighRisk, ComputerUseApprovalMode::AutoGuiAskShell) => Some("Saluran MCP lokal saat ini hanya mengizinkan operasi baca-saja dan desktop biasa. Operasi berisiko tinggi (Shell/menulis berkas) memerlukan mode “Otomatis penuh”."),
        _ => None,
      } {
        json!({
          "jsonrpc": "2.0",
          "id": id,
          "result": {
            "content": [{ "type": "text", "text": policy_err }],
            "isError": true
          }
        })
      } else {
        match execute_desktop_tool(tool_name, &tool_args, &cu_settings).await {
          Ok(out) => {
            let mut contents = vec![json!({ "type": "text", "text": out.text })];
            if let Some(b64) = out.screenshot_jpeg_b64 {
              contents.push(json!({
                "type": "image",
                "data": b64,
                "mimeType": "image/jpeg"
              }));
            }
            json!({
              "jsonrpc": "2.0",
              "id": id,
              "result": { "content": contents, "isError": false }
            })
          }
          Err(err) => json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
              "content": [{ "type": "text", "text": err }],
              "isError": true
            }
          }),
        }
      }
    }
    other => json!({
      "jsonrpc": "2.0",
      "id": id,
      "error": { "code": -32601, "message": format!("Method not found: {other}") }
    }),
  };

  let _ = write_http_response(&mut stream, "200 OK", &reply.to_string()).await;
  Ok(())
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn mcp_tool_namespacing_sanitizes_and_deduplicates() {
    let mut used = HashMap::new();
    let cfg = McpServerConfig {
      id: "playwright.local".to_string(),
      name: "Playwright".to_string(),
      enabled: true,
      transport: McpTransportKind::Stdio,
      command: "npx".to_string(),
      args: vec![],
      url: String::new(),
      bearer_token: String::new(),
    };
    let n1 = build_namespaced_tool_name(&cfg.id, "browser:navigate", &mut used);
    assert_eq!(n1, "mcp__playwright_local__browser_navigate");
    used.insert(
      n1.clone(),
      DiscoveredMcpBinding {
        server: cfg.clone(),
        remote_name: "browser:navigate".to_string(),
      },
    );
    let n2 = build_namespaced_tool_name(&cfg.id, "browser:navigate", &mut used);
    assert_eq!(n2, "mcp__playwright_local__browser_navigate_2");
  }

  #[test]
  fn parse_sse_or_json_rpc_handles_both_formats() {
    let direct = parse_sse_or_json_rpc(r#"{"jsonrpc":"2.0","id":2,"result":{"ok":true}}"#, 2)
      .expect("direct json should parse");
    assert_eq!(direct["result"]["ok"], true);

    let sse = "event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{\"tools\":[{\"name\":\"ping\"}]}}\n\n";
    let parsed_sse = parse_sse_or_json_rpc(sse, 2).expect("sse json should parse");
    assert_eq!(parsed_sse["result"]["tools"][0]["name"], "ping");
  }

  #[test]
  fn desktop_tools_convert_to_mcp_schema_cleanly() {
    let list = desktop_tools_to_mcp_list();
    assert!(list.iter().any(|t| t["name"] == "desktop_browser"));
    assert!(list.iter().any(|t| t["inputSchema"]["type"] == "object"));
  }
}
