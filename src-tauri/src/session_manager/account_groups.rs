use super::*;

/// ACC-07 account groups: named organizational folders of accounts.
/// Unlike group chats they carry no conversation; an account may sit in
/// several groups and deleting a group never deletes its accounts.

const MAX_ACCOUNT_GROUPS: usize = 100;
const MAX_ACCOUNT_GROUP_NAME_CHARS: usize = 32;

fn validate_account_group_name(
  groups: &[AccountGroupRecord],
  raw_name: &str,
  exclude_id: Option<&str>,
) -> Result<String, String> {
  let name = raw_name.trim();
  if name.is_empty() {
    return Err("账号分组名称不能为空".to_string());
  }
  if name.chars().count() > MAX_ACCOUNT_GROUP_NAME_CHARS {
    return Err("账号分组名称不能超过 32 个字".to_string());
  }
  if groups
    .iter()
    .any(|g| Some(g.id.as_str()) != exclude_id && g.name.eq_ignore_ascii_case(name))
  {
    return Err("已存在同名账号分组".to_string());
  }
  Ok(name.to_string())
}

/// Keep only members that are existing accounts, de-duplicated, in the
/// order given. Unknown keys (e.g. an account deleted concurrently) are
/// pruned rather than failing the whole save.
fn normalize_account_group_members(
  accounts: &[AccountRecord],
  members: Vec<AccountKey>,
) -> Vec<AccountKey> {
  let mut seen: HashSet<(ProviderId, String)> = HashSet::new();
  members
    .into_iter()
    .filter(|m| {
      accounts
        .iter()
        .any(|a| a.provider_id == m.provider_id && a.uuid == m.uuid)
        && seen.insert((m.provider_id.clone(), m.uuid.clone()))
    })
    .collect()
}

impl SessionManager {
  pub async fn create_account_group(
    &self,
    app: &AppHandle,
    name: String,
    members: Vec<AccountKey>,
  ) -> Result<ManagerSnapshot, String> {
    let snap = {
      let mut locked = self.inner.lock().await;
      if locked.store.account_groups.len() >= MAX_ACCOUNT_GROUPS {
        return Err("账号分组数量已达上限".to_string());
      }
      let clean_name = validate_account_group_name(&locked.store.account_groups, &name, None)?;
      let now = now_ms();
      let members = normalize_account_group_members(&locked.store.accounts, members);
      locked.store.account_groups.push(AccountGroupRecord {
        id: Uuid::new_v4().hyphenated().to_string(),
        name: clean_name,
        members,
        created_at_ms: now,
        updated_at_ms: now,
      });
      if let Err(err) = locked.persist_metadata() {
        locked.store.account_groups.pop();
        return Err(err);
      }
      self.mark_store_dirty();
      Self::snapshot_from_locked(&locked)
    };
    self.emit_snapshot(app, &snap);
    Ok(snap)
  }

  pub async fn update_account_group(
    &self,
    app: &AppHandle,
    group_id: String,
    name: String,
    members: Vec<AccountKey>,
  ) -> Result<ManagerSnapshot, String> {
    let snap = {
      let mut locked = self.inner.lock().await;
      let idx = locked
        .store
        .account_groups
        .iter()
        .position(|g| g.id == group_id)
        .ok_or_else(|| "未找到对应的账号分组".to_string())?;
      let clean_name =
        validate_account_group_name(&locked.store.account_groups, &name, Some(&group_id))?;
      let previous = locked.store.account_groups[idx].clone();
      locked.store.account_groups[idx].name = clean_name;
      locked.store.account_groups[idx].members =
        normalize_account_group_members(&locked.store.accounts, members);
      locked.store.account_groups[idx].updated_at_ms = now_ms();
      if let Err(err) = locked.persist_metadata() {
        locked.store.account_groups[idx] = previous;
        return Err(err);
      }
      self.mark_store_dirty();
      Self::snapshot_from_locked(&locked)
    };
    self.emit_snapshot(app, &snap);
    Ok(snap)
  }

  pub async fn delete_account_group(
    &self,
    app: &AppHandle,
    group_id: String,
  ) -> Result<ManagerSnapshot, String> {
    let snap = {
      let mut locked = self.inner.lock().await;
      let Some(idx) = locked
        .store
        .account_groups
        .iter()
        .position(|g| g.id == group_id)
      else {
        return Err("未找到对应的账号分组".to_string());
      };
      let removed = locked.store.account_groups.remove(idx);
      if let Err(err) = locked.persist_metadata() {
        locked.store.account_groups.insert(idx, removed);
        return Err(err);
      }
      self.mark_store_dirty();
      Self::snapshot_from_locked(&locked)
    };
    self.emit_snapshot(app, &snap);
    Ok(snap)
  }

  pub async fn reorder_account_groups(
    &self,
    app: &AppHandle,
    ordered_group_ids: Vec<String>,
  ) -> Result<ManagerSnapshot, String> {
    let snap = {
      let mut locked = self.inner.lock().await;
      let rank: HashMap<&str, usize> = ordered_group_ids
        .iter()
        .enumerate()
        .map(|(idx, id)| (id.as_str(), idx))
        .collect();
      let previous = locked.store.account_groups.clone();
      locked.store.account_groups.sort_by_key(|g| {
        rank.get(g.id.as_str()).copied().unwrap_or(usize::MAX)
      });
      if let Err(err) = locked.persist_metadata() {
        locked.store.account_groups = previous;
        return Err(err);
      }
      self.mark_store_dirty();
      Self::snapshot_from_locked(&locked)
    };
    self.emit_snapshot(app, &snap);
    Ok(snap)
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  fn account(provider: ProviderId, uuid: &str) -> AccountRecord {
    AccountRecord {
      provider_id: provider,
      uuid: uuid.to_string(),
      alias: uuid.to_string(),
      created_at_ms: 0,
      auto_alias: false,
      proxy_url: None,
      proxy_via_relay: false,
      proxy_pool_id: None,
      proxy_pool_node_id: None,
      proxy_session_nonce: None,
      timezone: None,
      avatar_url: None,
      quota_text: None,
      quota_percent: None,
      quota_detail: None,
      auth_state: AuthState::Unknown,
      auth_updated_at_ms: 0,
      cookie_expires_at_ms: None,
      cookie_session_only: false,
      lightweight_chat: false,
      cue_agents: Vec::new(),
      active_cue_agent_uid: None,
    }
  }

  #[test]
  fn account_group_name_validation() {
    let groups = vec![AccountGroupRecord {
      id: "g1".to_string(),
      name: "Kerja".to_string(),
      members: Vec::new(),
      created_at_ms: 0,
      updated_at_ms: 0,
    }];
    assert!(validate_account_group_name(&groups, "  ", None).is_err());
    assert!(validate_account_group_name(&groups, "kerja", None).is_err());
    assert_eq!(
      validate_account_group_name(&groups, " Kerja ", Some("g1")).unwrap(),
      "Kerja"
    );
    assert!(validate_account_group_name(&groups, &"x".repeat(33), None).is_err());
  }

  #[test]
  fn account_group_members_pruned_and_deduped() {
    let accounts = vec![account(
      ProviderId::muse(),
      "00000000-0000-4000-8000-000000000001",
    )];
    let key = AccountKey {
      provider_id: ProviderId::muse(),
      uuid: "00000000-0000-4000-8000-000000000001".to_string(),
    };
    let unknown = AccountKey {
      provider_id: ProviderId::muse(),
      uuid: "00000000-0000-4000-8000-000000000099".to_string(),
    };
    let normalized =
      normalize_account_group_members(&accounts, vec![key.clone(), unknown, key.clone()]);
    assert_eq!(normalized, vec![key]);
  }
}
