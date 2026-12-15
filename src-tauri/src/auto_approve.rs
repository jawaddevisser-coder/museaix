//! Policy-based Auto Approve (Stage 1b, S8; PRD 6.6).
//!
//! Replaces the old "approve everything except dangerous keywords" model
//! with a category policy:
//!
//! - Default OFF (the global toggle in settings; it is also the
//!   pause/disable switch — turning it off stops every path immediately).
//! - Allowlist only: a request is auto-approved only when it clearly falls
//!   in a safe, read-only category (fetch/read/search/browse/list/view,
//!   tool-schema discovery). Approval always uses a one-time decision
//!   (`allow_once` style); `allow_always` / `allow_session` are never
//!   selected automatically, for any category.
//! - Permanent denylist: payment/purchase, deletion, security changes,
//!   sending/uploading/sharing data, logout, irreversible actions, secret
//!   input, and arbitrary command execution always require a human.
//! - Unknown category: DENY auto-approval / ask a human (the approval is
//!   left pending for the user, exactly as if Auto Approve were off).
//! - Every evaluation on the protocol paths is appended to a persistent
//!   audit log (`auto-approve-audit.jsonl` in the app data directory):
//!   timestamp, slot/account, provider, approval id, category, matched
//!   rule, outcome, and a redacted summary excerpt. The settings UI can
//!   view the tail of the log. WebView DOM-click decisions use the same
//!   category policy in JS and are recorded in-page
//!   (`window.__maamAutoApproveAudit`); account WebViews intentionally
//!   have no IPC bridge to Rust, so those entries are not persisted.
//!
//! Per-slot rules (PRD 6.6) are NOT implemented yet: settings currently
//! hold a single global boolean and `AccountRecord` has no per-account
//! policy field, so per-slot rules need a storage field + snapshot +
//! settings UI + sync-merge handling. Design when implemented: add
//! `auto_approve: Option<bool>` per account (None = inherit global),
//! evaluate `global && slot.unwrap_or(true)`, and record the slot rule in
//! the audit log. Until then the global toggle applies to all slots.

use crate::storage::DirectApprovalRequest;
use std::collections::HashSet;
use std::io::Write;
use std::path::PathBuf;
use std::sync::{Mutex, OnceLock};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyOutcome {
  /// Safe allowlist category; decision is a one-time allow.
  AllowOnce(String),
  /// Sensitive denylist category; a human must confirm.
  AskHumanSensitive,
  /// Unrecognised category; default deny / ask a human.
  AskHumanUnknown,
  /// Safe category but the only options offered are always/session
  /// grants, which are never auto-selected.
  AskHumanNoOnceOption,
}

#[derive(Debug, Clone)]
pub struct PolicyEvaluation {
  pub category: &'static str,
  pub rule: String,
  pub outcome: PolicyOutcome,
}

impl PolicyEvaluation {
  pub fn decision(&self) -> Option<String> {
    match &self.outcome {
      PolicyOutcome::AllowOnce(d) => Some(d.clone()),
      _ => None,
    }
  }

  pub fn outcome_label(&self) -> &'static str {
    match self.outcome {
      PolicyOutcome::AllowOnce(_) => "allow_once",
      PolicyOutcome::AskHumanSensitive => "ask_human_sensitive",
      PolicyOutcome::AskHumanUnknown => "ask_human_unknown",
      PolicyOutcome::AskHumanNoOnceOption => "ask_human_no_once_option",
    }
  }
}

fn contains_ascii_word_phrase(haystack_lower: &str, phrase: &str) -> bool {
  let bytes = haystack_lower.as_bytes();
  let mut offset = 0usize;
  while let Some(pos) = haystack_lower[offset..].find(phrase) {
    let start = offset + pos;
    let end = start + phrase.len();
    let before_ok = start == 0 || !bytes[start - 1].is_ascii_alphanumeric();
    let after_ok = end == bytes.len() || !bytes[end].is_ascii_alphanumeric();
    if before_ok && after_ok {
      return true;
    }
    offset = start + 1;
  }
  false
}

struct CategoryRule {
  category: &'static str,
  ascii_terms: &'static [&'static str],
  cjk_terms: &'static [&'static str],
}

/// Permanent denylist. Checked before the allowlist, so a request that
/// mentions both a safe verb and a sensitive object ("read the saved
/// password", "download and delete") is never auto-approved.
const SENSITIVE_RULES: &[CategoryRule] = &[
  CategoryRule {
    category: "payment_purchase",
    ascii_terms: &[
      "payment", "pay now", "purchase", "billing", "checkout", "subscribe",
      "subscription payment", "charge", "transfer money", "bank transfer",
      "credit card", "debit card", "card_fill", "cardfill", "银行卡",
    ],
    cjk_terms: &["支付", "付款", "购买", "订阅", "充值", "转账", "信用卡"],
  },
  CategoryRule {
    category: "deletion",
    ascii_terms: &[
      "delete", "remove", "erase", "wipe", "destroy", "clear all",
      "empty trash", "account_delete",
    ],
    cjk_terms: &["删除", "移除", "清空"],
  },
  CategoryRule {
    category: "logout",
    ascii_terms: &["logout", "log out", "sign out", "log out all", "sign out all"],
    cjk_terms: &["注销", "退出登录", "退出账户", "确认退出"],
  },
  CategoryRule {
    category: "security_change",
    ascii_terms: &[
      "password", "credential", "oauth_revoke", "change email",
      "change password", "reset password", "two-factor", "2fa",
      "security settings", "create api key", "api key creation",
      "revoke access", "grant admin",
    ],
    cjk_terms: &["密码", "更改邮箱", "安全设置"],
  },
  CategoryRule {
    category: "sensitive_data_send",
    ascii_terms: &[
      "upload", "share information", "share data", "send data",
      "send email", "send message", "export data", "export all",
      "upload_file", "share with",
    ],
    cjk_terms: &["上传", "发送", "分享信息", "导出"],
  },
  CategoryRule {
    category: "irreversible",
    ascii_terms: &[
      "irreversible", "permanently", "format_disk", "format disk",
      "rm -rf", "deactivate", "reset account", "factory reset",
      "close account", "terminate account",
    ],
    cjk_terms: &["停用", "封禁", "永久"],
  },
  CategoryRule {
    category: "command_execution",
    ascii_terms: &[
      "run command", "execute command", "shell command", "run script",
      "execute script", "terminal command", "run_code", "execute_code",
      "shell", "bash", "powershell",
    ],
    cjk_terms: &["运行命令", "执行命令", "终端"],
  },
];

/// Allowlist: clearly safe, read-only categories only.
const SAFE_RULES: &[CategoryRule] = &[
  CategoryRule {
    category: "tool_schema_discovery",
    ascii_terms: &[
      "tool schema", "list tools", "discover tools", "fetch tool",
      "tool list", "available tools",
    ],
    cjk_terms: &["工具列表", "工具架构"],
  },
  CategoryRule {
    category: "read_only_fetch",
    ascii_terms: &[
      "fetch", "read", "search", "browse", "open page", "open url",
      "open link", "view", "list", "look up", "lookup", "inspect",
      "download", "get page", "get file", "get data", "retrieve",
      "check status", "web search", "read_file", "list_files",
      "search_web", "fetch_url", "browse_web",
    ],
    cjk_terms: &[
      "读取", "查看", "搜索", "浏览", "查询", "获取", "下载", "打开页面",
      "列出",
    ],
  },
];

fn match_rule<'a>(rules: &'a [CategoryRule], combined: &str, lower: &str) -> Option<(&'a CategoryRule, String)> {
  for rule in rules {
    for term in rule.cjk_terms {
      if combined.contains(term) {
        return Some((rule, format!("term:{term}")));
      }
    }
    for term in rule.ascii_terms {
      if contains_ascii_word_phrase(lower, term) {
        return Some((rule, format!("term:{term}")));
      }
    }
  }
  None
}

/// One-time allow decisions that may be auto-selected for allowlist
/// categories. `allow_always` / `allow_session` (and any other
/// persistent grant) are deliberately absent and are never chosen.
const ONCE_DECISIONS: &[&str] = &[
  "allow_once",
  "approve_once",
  "allow_this_time",
  "allow",
  "approve",
  "grant",
  "accept",
  "confirm",
];

fn is_persistent_grant(decision_lower: &str) -> bool {
  decision_lower.contains("always") || decision_lower.contains("session")
}

fn pick_once_decision(approval: &DirectApprovalRequest) -> Option<String> {
  for target in ONCE_DECISIONS {
    if let Some(opt) = approval.options.iter().find(|o| {
      !o.destructive && o.decision.trim().eq_ignore_ascii_case(target)
    }) {
      return Some(opt.decision.clone());
    }
  }
  None
}

/// Evaluate one approval request against the category policy.
/// `provider_is_muse` / `provider_is_hark` gate which providers may be
/// auto-approved at all (unchanged from upstream behaviour); every other
/// provider is unknown-category and asks a human.
pub fn evaluate(
  provider_is_muse: bool,
  provider_is_hark: bool,
  approval: &DirectApprovalRequest,
) -> PolicyEvaluation {
  // Secret-input approvals (decision payload carries a secretId) always
  // require a human, whatever the summary says.
  if approval
    .options
    .iter()
    .any(|o| o.decision.trim_start().starts_with('{') || o.decision.contains("secretId"))
  {
    return PolicyEvaluation {
      category: "secret_input",
      rule: "option:secretId".to_string(),
      outcome: PolicyOutcome::AskHumanSensitive,
    };
  }

  if !provider_is_muse && !provider_is_hark {
    return PolicyEvaluation {
      category: "unknown_provider",
      rule: "provider:not_allowlisted".to_string(),
      outcome: PolicyOutcome::AskHumanUnknown,
    };
  }

  let hint = approval.display_hint.as_deref().unwrap_or("");
  let combined = format!("{} {}", approval.summary, hint);
  let lower = combined.to_ascii_lowercase();

  if let Some((rule, matched)) = match_rule(SENSITIVE_RULES, &combined, &lower) {
    return PolicyEvaluation {
      category: rule.category,
      rule: matched,
      outcome: PolicyOutcome::AskHumanSensitive,
    };
  }

  if let Some((rule, matched)) = match_rule(SAFE_RULES, &combined, &lower) {
    if let Some(decision) = pick_once_decision(approval) {
      return PolicyEvaluation {
        category: rule.category,
        rule: matched,
        outcome: PolicyOutcome::AllowOnce(decision),
      };
    }
    if approval.options.is_empty() && provider_is_muse {
      // Protocol approvals with no explicit options use the default
      // one-time decision; only reached for allowlist categories.
      return PolicyEvaluation {
        category: rule.category,
        rule: format!("{matched};options:empty_default_once"),
        outcome: PolicyOutcome::AllowOnce("allow_once".to_string()),
      };
    }
    let only_persistent = approval
      .options
      .iter()
      .filter(|o| !o.destructive)
      .all(|o| is_persistent_grant(&o.decision.trim().to_ascii_lowercase()));
    return PolicyEvaluation {
      category: rule.category,
      rule: format!(
        "{matched};{}",
        if only_persistent {
          "options:only_always_or_session"
        } else {
          "options:no_once_decision"
        }
      ),
      outcome: PolicyOutcome::AskHumanNoOnceOption,
    };
  }

  PolicyEvaluation {
    category: "unknown",
    rule: "no_category_matched".to_string(),
    outcome: PolicyOutcome::AskHumanUnknown,
  }
}

// ---------------------------------------------------------------------------
// Persistent audit log

static AUDIT_PATH: OnceLock<Mutex<Option<PathBuf>>> = OnceLock::new();
static AUDIT_SEEN: OnceLock<Mutex<HashSet<String>>> = OnceLock::new();

const AUDIT_FILE_NAME: &str = "auto-approve-audit.jsonl";
const AUDIT_MAX_BYTES: u64 = 2 * 1024 * 1024;

/// Called once at startup with the app data directory.
pub fn init_audit_log(app_data_dir: &std::path::Path) {
  let cell = AUDIT_PATH.get_or_init(|| Mutex::new(None));
  if let Ok(mut slot) = cell.lock() {
    *slot = Some(app_data_dir.join(AUDIT_FILE_NAME));
  }
}

pub fn audit_log_path() -> Option<PathBuf> {
  AUDIT_PATH
    .get()
    .and_then(|cell| cell.lock().ok())
    .and_then(|slot| slot.clone())
}

/// Read the last `max_lines` audit entries (for the settings UI / export).
pub fn read_audit_tail(max_lines: usize) -> Vec<String> {
  let Some(path) = audit_log_path() else {
    return Vec::new();
  };
  let Ok(content) = std::fs::read_to_string(&path) else {
    return Vec::new();
  };
  let lines: Vec<&str> = content.lines().filter(|l| !l.trim().is_empty()).collect();
  let start = lines.len().saturating_sub(max_lines);
  lines[start..].iter().map(|s| s.to_string()).collect()
}

fn now_ms() -> u64 {
  std::time::SystemTime::now()
    .duration_since(std::time::UNIX_EPOCH)
    .map(|d| d.as_millis() as u64)
    .unwrap_or(0)
}

/// Append one audit entry. Repeated evaluations of the same approval with
/// the same outcome (the watcher polls pending approvals) are recorded
/// once per process.
pub fn record_audit(
  slot: Option<&str>,
  provider: &str,
  source: &str,
  approval: &DirectApprovalRequest,
  evaluation: &PolicyEvaluation,
) {
  let Some(path) = audit_log_path() else {
    return;
  };
  let dedupe_key = format!(
    "{}|{}|{}",
    approval.approval_id,
    evaluation.category,
    evaluation.outcome_label()
  );
  {
    let seen = AUDIT_SEEN.get_or_init(|| Mutex::new(HashSet::new()));
    if let Ok(mut set) = seen.lock() {
      if set.len() > 1024 {
        set.clear();
      }
      if !set.insert(dedupe_key) {
        return;
      }
    }
  }
  let summary_excerpt: String = approval.summary.chars().take(200).collect();
  let entry = serde_json::json!({
    "tsMs": now_ms(),
    "slot": slot,
    "provider": provider,
    "source": source,
    "approvalId": approval.approval_id,
    "category": evaluation.category,
    "rule": evaluation.rule,
    "outcome": evaluation.outcome_label(),
    "decision": evaluation.decision(),
    "summary": crate::log_redact::redact_log_text(&summary_excerpt),
  });
  // Simple size rotation: keep one previous file.
  if let Ok(meta) = std::fs::metadata(&path) {
    if meta.len() > AUDIT_MAX_BYTES {
      let _ = std::fs::rename(&path, path.with_extension("jsonl.1"));
    }
  }
  if let Ok(mut file) = std::fs::OpenOptions::new()
    .create(true)
    .append(true)
    .open(&path)
  {
    let _ = writeln!(file, "{entry}");
  }
}

/// Evaluate + audit; returns the one-time decision to submit, if any.
pub fn evaluate_and_audit(
  slot: Option<&str>,
  provider_label: &str,
  provider_is_muse: bool,
  provider_is_hark: bool,
  source: &str,
  approval: &DirectApprovalRequest,
) -> Option<String> {
  let evaluation = evaluate(provider_is_muse, provider_is_hark, approval);
  record_audit(slot, provider_label, source, approval, &evaluation);
  evaluation.decision()
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::storage::DirectApprovalOption;

  fn req(summary: &str, hint: Option<&str>, decisions: &[&str]) -> DirectApprovalRequest {
    DirectApprovalRequest {
      provider: "muse".to_string(),
      approval_id: "ap-1".to_string(),
      conversation_id: None,
      dispatch_id: None,
      display_hint: hint.map(ToString::to_string),
      message_revision: Some(1),
      allow_always_scope: None,
      input_mode: None,
      input_placeholder: None,
      summary: summary.to_string(),
      options: decisions
        .iter()
        .map(|d| DirectApprovalOption {
          label: d.to_string(),
          decision: d.to_string(),
          destructive: *d == "deny",
        })
        .collect(),
    }
  }

  #[test]
  fn safe_read_only_allows_once() {
    let r = req(
      "Allow Muse to fetch tool schema",
      Some("tool_consent"),
      &["allow_once", "allow_always", "deny"],
    );
    let ev = evaluate(true, false, &r);
    assert_eq!(ev.decision().as_deref(), Some("allow_once"));
    assert_eq!(ev.outcome_label(), "allow_once");

    let r = req("Allow Muse to search the web", None, &["approve_once", "deny"]);
    assert_eq!(evaluate(true, false, &r).decision().as_deref(), Some("approve_once"));
  }

  #[test]
  fn sensitive_categories_ask_human() {
    for summary in [
      "Proceed with payment checkout",
      "Delete this file permanently",
      "Enter account password to continue",
      "Log out of all devices",
      "Allow Muse to share information with upload.gofile.io?",
      "Run shell command to build the project",
      "Read the saved credential",
    ] {
      let r = req(summary, None, &["allow_once", "allow_always", "deny"]);
      let ev = evaluate(true, false, &r);
      assert_eq!(ev.decision(), None, "expected ask-human: {summary}");
      assert_eq!(ev.outcome_label(), "ask_human_sensitive", "{summary}");
    }
    // Hint-driven sensitive category (upload_file).
    let r = req(
      "Allow Muse to continue?",
      Some("tool_consent | upload_file"),
      &["allow_once", "deny"],
    );
    assert_eq!(evaluate(true, false, &r).decision(), None);
    // Secret input option.
    let r = req(
      "Use saved credential",
      Some("credential"),
      &[r#"{"approved":true,"secretId":"sec_1"}"#, "deny"],
    );
    assert_eq!(evaluate(true, false, &r).decision(), None);
  }

  #[test]
  fn unknown_category_denies_auto_approve() {
    let r = req(
      "Allow Muse to do the thing with the widget?",
      Some("tool_consent"),
      &["allow_once", "deny"],
    );
    let ev = evaluate(true, false, &r);
    assert_eq!(ev.decision(), None);
    assert_eq!(ev.outcome_label(), "ask_human_unknown");
    // Unknown provider never auto-approves, even for safe text.
    let r = req("Allow fetching the page", None, &["allow_once", "deny"]);
    assert_eq!(evaluate(false, false, &r).decision(), None);
  }

  #[test]
  fn allow_always_and_session_never_auto_selected() {
    // Safe category, but only persistent grants offered.
    let r = req(
      "Allow Muse to fetch the page",
      None,
      &["allow_always", "allow_session", "deny"],
    );
    let ev = evaluate(true, false, &r);
    assert_eq!(ev.decision(), None);
    assert_eq!(ev.outcome_label(), "ask_human_no_once_option");
    // Sensitive category with an always option present.
    let r = req("Delete the account", None, &["allow_always", "deny"]);
    assert_eq!(evaluate(true, false, &r).decision(), None);
    // Once option is preferred over always when both exist.
    let r = req(
      "Allow Muse to read the file",
      None,
      &["allow_always", "allow_once", "deny"],
    );
    assert_eq!(evaluate(true, false, &r).decision().as_deref(), Some("allow_once"));
  }
}
