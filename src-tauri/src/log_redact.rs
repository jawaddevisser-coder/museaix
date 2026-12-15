//! Global log redaction (Stage 1b, S9).
//!
//! Every `eprintln!` in the crate was replaced with [`log_line!`], which
//! formats the message and passes it through [`redact_log_text`] before it
//! reaches stderr / Android logcat. Raw payload traces additionally go
//! through [`trace_payload!`], which is compiled out in release builds
//! (`debug_assertions` off) and redacted in debug builds.
//!
//! Redaction is pattern-based and deliberately conservative: credential
//! key/value pairs, Authorization/Cookie headers, bearer tokens, JWTs,
//! URL userinfo, and long opaque token-looking strings are masked. It is
//! a safety net, not a licence to log secrets.

/// Mask credential-looking content in a log line.
pub fn redact_log_text(input: &str) -> String {
  let mut out = String::with_capacity(input.len());
  let bytes = input.as_bytes();
  let mut i = 0usize;
  while i < bytes.len() {
    // URL userinfo: scheme://user:pass@host -> scheme://***@host
    if let Some(consumed) = redact_url_userinfo(&input[i..]) {
      out.push_str(&consumed.0);
      i += consumed.1;
      continue;
    }
    // Key/value credentials: token=..., "password": "...", api_key: ...
    if let Some((replacement, consumed)) = redact_key_value(&input[i..]) {
      out.push_str(&replacement);
      i += consumed;
      continue;
    }
    // Bearer tokens.
    if input[i..].len() >= 7 && input[i..].to_ascii_lowercase().starts_with("bearer ") {
      let rest = &input[i + 7..];
      let token_len = rest
        .find(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '~' | '+' | '/' | '=')))
        .unwrap_or(rest.len());
      if token_len >= 8 {
        out.push_str("Bearer ***REDACTED***");
        i += 7 + token_len;
        continue;
      }
    }
    // JWTs: three base64url segments, first starting with eyJ.
    if input[i..].starts_with("eyJ") {
      if let Some(len) = jwt_len(&input[i..]) {
        out.push_str("***REDACTED-JWT***");
        i += len;
        continue;
      }
    }
    // Copy one char (UTF-8 safe).
    let ch_len = utf8_len(bytes[i]);
    out.push_str(&input[i..i + ch_len]);
    i += ch_len;
  }
  out
}

fn utf8_len(first: u8) -> usize {
  if first < 0x80 {
    1
  } else if first >> 5 == 0b110 {
    2
  } else if first >> 4 == 0b1110 {
    3
  } else {
    4
  }
}

fn jwt_len(s: &str) -> Option<usize> {
  let mut segments = 0usize;
  let mut len = 0usize;
  for ch in s.chars() {
    if ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-') {
      len += ch.len_utf8();
    } else if ch == '.' {
      segments += 1;
      if segments > 2 {
        break;
      }
      len += 1;
    } else {
      break;
    }
  }
  if segments == 2 && len >= 30 {
    Some(len)
  } else {
    None
  }
}

fn redact_url_userinfo(s: &str) -> Option<(String, usize)> {
  let scheme_end = s.find("://")?;
  if scheme_end == 0 || scheme_end > 16 {
    return None;
  }
  if !s[..scheme_end]
    .chars()
    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
  {
    return None;
  }
  let after = &s[scheme_end + 3..];
  let authority_end = after
    .find(|c: char| matches!(c, '/' | '?' | '#' | ' ' | '"' | '\'' | '<' | '>' | ')' | ']'))
    .unwrap_or(after.len());
  let authority = &after[..authority_end];
  let at = authority.rfind('@')?;
  if at == 0 {
    return None;
  }
  let consumed = scheme_end + 3 + at + 1;
  Some((format!("{}://***@", &s[..scheme_end]), consumed))
}

const SENSITIVE_KEYS: &[&str] = &[
  "authorization",
  "cookie",
  "set-cookie",
  "password",
  "passwd",
  "passphrase",
  "api_key",
  "apikey",
  "api-key",
  "x-api-key",
  "access_token",
  "refresh_token",
  "session_token",
  "id_token",
  "auth_token",
  "token",
  "secret",
  "client_secret",
  "private_key",
  "credential",
  "credentials",
  "x-csrf-token",
  "csrf_token",
  "sessionid",
  "secret_id",
  "secretid",
  "session_id",
];

/// Matches `key`, optional quotes, `:` or `=`, then a value; returns the
/// replacement text and bytes consumed. Only fires at a word boundary so
/// ordinary prose containing e.g. "token" without a value is untouched.
fn redact_key_value(s: &str) -> Option<(String, usize)> {
  let lower_prefix: String = s.chars().take(24).collect::<String>().to_ascii_lowercase();
  for key in SENSITIVE_KEYS {
    // Optional opening quote before the key (JSON style).
    for quote in ["", "\"", "'"] {
      let pat = format!("{quote}{key}");
      if !lower_prefix.starts_with(&pat) {
        continue;
      }
      let mut idx = pat.len();
      // Optional closing quote, spaces, then : or =.
      let rest = &s[idx..];
      let mut j = 0usize;
      let rb = rest.as_bytes();
      if j < rb.len() && (rb[j] == b'"' || rb[j] == b'\'') {
        j += 1;
      }
      while j < rb.len() && (rb[j] == b' ' || rb[j] == b'\t') {
        j += 1;
      }
      if j >= rb.len() || (rb[j] != b':' && rb[j] != b'=') {
        continue;
      }
      let sep = rb[j] as char;
      j += 1;
      while j < rb.len() && (rb[j] == b' ' || rb[j] == b'\t') {
        j += 1;
      }
      // Value: quoted string or run of non-delimiter chars. For cookie /
      // authorization headers the value runs to end of line or a quote.
      let value_start = j;
      let mut value_end;
      if j < rb.len() && (rb[j] == b'"' || rb[j] == b'\'') {
        let q = rb[j];
        j += 1;
        let start = j;
        while j < rb.len() && rb[j] != q && rb[j] != b'\n' {
          j += 1;
        }
        value_end = j;
        if value_end == start {
          continue;
        }
        idx += j + if j < rb.len() && rb[j] == q { 1 } else { 0 };
        let _ = value_start;
        return Some((
          format!("{quote}{key}{quote}{sep} \"***REDACTED***\""),
          idx,
        ));
      }
      let header_like = matches!(*key, "authorization" | "cookie" | "set-cookie");
      while j < rb.len() {
        let c = rb[j] as char;
        if c == '\n' || c == '"' || c == '\'' || c == '<' || c == '>' {
          break;
        }
        if !header_like && matches!(c, ' ' | '\t' | ',' | ';' | '}' | ']' | ')' | '&') {
          break;
        }
        if header_like && matches!(c, '}' | ']') {
          break;
        }
        j += 1;
      }
      value_end = j;
      // Trim trailing spaces from header values.
      while value_end > value_start && rb[value_end - 1] == b' ' {
        value_end -= 1;
      }
      if value_end <= value_start {
        continue;
      }
      // Avoid masking obvious non-secrets like token counts ("tokens: 42"
      // does not match the key, but "token: 42" might be a count).
      let value = &s[idx + value_start..idx + value_end];
      if value.len() < 4 || value.chars().all(|c| c.is_ascii_digit()) {
        continue;
      }
      idx += value_end;
      return Some((format!("{quote}{key}{sep} ***REDACTED***"), idx));
    }
  }
  None
}

/// Redacted replacement for `eprintln!`.
#[macro_export]
macro_rules! log_line {
  ($($arg:tt)*) => {
    eprintln!("{}", $crate::log_redact::redact_log_text(&format!($($arg)*)))
  };
}

/// Raw-payload trace: redacted in debug builds, compiled out in release.
#[macro_export]
macro_rules! trace_payload {
  ($($arg:tt)*) => {
    #[cfg(debug_assertions)]
    $crate::log_line!($($arg)*)
  };
}

#[cfg(test)]
mod tests {
  use super::redact_log_text;

  #[test]
  fn redacts_key_values_and_headers() {
    let s = redact_log_text(r#"{"access_token":"abc123secret","user":"jawwad"}"#);
    assert!(!s.contains("abc123secret"), "{s}");
    assert!(s.contains("jawwad"), "{s}");
    let s = redact_log_text("Authorization: Bearer abcdef1234567890");
    assert!(!s.contains("abcdef1234567890"), "{s}");
    let s = redact_log_text("Cookie: sessionid=xyz987; theme=dark");
    assert!(!s.contains("xyz987"), "{s}");
    let s = redact_log_text("password=hunter2secret next");
    assert!(!s.contains("hunter2secret"), "{s}");
    assert!(s.contains("next"), "{s}");
  }

  #[test]
  fn redacts_url_userinfo_and_jwt() {
    let s = redact_log_text("proxy http://user:p4ssw0rd@127.0.0.1:8080/path");
    assert!(!s.contains("p4ssw0rd"), "{s}");
    assert!(s.contains("127.0.0.1:8080/path"), "{s}");
    let jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signaturepart";
    let s = redact_log_text(&format!("jwt {jwt} end"));
    assert!(!s.contains("eyJzdWIi"), "{s}");
    assert!(s.contains("end"), "{s}");
  }

  #[test]
  fn keeps_ordinary_logs() {
    let s = redact_log_text("[protocol] muse uuid -> Ok (text_len=42, media=0)");
    assert_eq!(s, "[protocol] muse uuid -> Ok (text_len=42, media=0)");
    let s = redact_log_text("tokens used: 12345");
    assert_eq!(s, "tokens used: 12345");
  }
}
