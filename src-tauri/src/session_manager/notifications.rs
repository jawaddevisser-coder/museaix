use super::*;

// MSG-02 Notification Center: persisted history of the notifications that
// already flow through `notify_ai_reply` (direct/group replies and account
// health alerts), plus update-available notices recorded by the frontend
// check. Recording is independent of popup/sound settings: the center is
// the place to catch what was missed. Entries are pruned to a bounded
// history; read entries go first.

pub const MAX_NOTIFICATIONS: usize = 200;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NotificationCenterState {
  pub items: Vec<NotificationRecord>,
  pub unread_count: usize,
}

fn prune_notifications(items: &mut Vec<NotificationRecord>) {
  // Newest first is the storage order.
  while items.len() > MAX_NOTIFICATIONS {
    // Drop the oldest read entry first; fall back to the oldest overall.
    let idx = items
      .iter()
      .rposition(|n| n.read)
      .unwrap_or(items.len() - 1);
    items.remove(idx);
  }
}

impl SessionManager {
  fn center_state(items: &[NotificationRecord]) -> NotificationCenterState {
    NotificationCenterState {
      unread_count: items.iter().filter(|n| !n.read).count(),
      items: items.to_vec(),
    }
  }

  /// Record one entry. Called from `notify_ai_reply` for every non-test
  /// notification, before the popup/sound gates. `already_seen` marks the
  /// entry read when the user is looking at that exact chat, focused.
  pub(super) async fn record_notification(
    &self,
    kind: &str,
    title: &str,
    body: &str,
    provider_id: Option<String>,
    account_uuid: Option<String>,
    group_id: Option<String>,
    already_seen: bool,
  ) {
    let entry = NotificationRecord {
      id: Uuid::new_v4().to_string(),
      created_at_ms: now_ms(),
      kind: kind.to_string(),
      title: title.chars().take(160).collect(),
      // Preview only, already truncated/redacted by callers; cap again.
      body: body.chars().take(240).collect(),
      provider_id,
      account_uuid,
      group_id,
      read: already_seen,
    };
    let mut locked = self.inner.lock().await;
    locked.store.notifications.insert(0, entry);
    prune_notifications(&mut locked.store.notifications);
    locked.persist_or_notify(MessageWrites::Unchanged);
  }

  pub async fn list_notifications(&self) -> NotificationCenterState {
    let locked = self.inner.lock().await;
    Self::center_state(&locked.store.notifications)
  }

  pub async fn mark_notification_read(&self, id: &str) -> NotificationCenterState {
    let mut locked = self.inner.lock().await;
    if let Some(entry) = locked.store.notifications.iter_mut().find(|n| n.id == id) {
      entry.read = true;
      locked.persist_or_notify(MessageWrites::Unchanged);
    }
    Self::center_state(&locked.store.notifications)
  }

  pub async fn mark_all_notifications_read(&self) -> NotificationCenterState {
    let mut locked = self.inner.lock().await;
    if locked.store.notifications.iter().any(|n| !n.read) {
      for entry in locked.store.notifications.iter_mut() {
        entry.read = true;
      }
      locked.persist_or_notify(MessageWrites::Unchanged);
    }
    Self::center_state(&locked.store.notifications)
  }

  pub async fn delete_notification(&self, id: &str) -> NotificationCenterState {
    let mut locked = self.inner.lock().await;
    let before = locked.store.notifications.len();
    locked.store.notifications.retain(|n| n.id != id);
    if locked.store.notifications.len() != before {
      locked.persist_or_notify(MessageWrites::Unchanged);
    }
    Self::center_state(&locked.store.notifications)
  }

  pub async fn clear_notifications(&self) -> NotificationCenterState {
    let mut locked = self.inner.lock().await;
    if !locked.store.notifications.is_empty() {
      locked.store.notifications.clear();
      locked.persist_or_notify(MessageWrites::Unchanged);
    }
    Self::center_state(&locked.store.notifications)
  }

  /// Update-available notice, recorded once per version by the frontend
  /// update check. Deduped by title so repeated checks do not spam.
  pub async fn record_update_notification(
    &self,
    version: &str,
  ) -> NotificationCenterState {
    let version: String = version.trim().chars().take(32).collect();
    let mut locked = self.inner.lock().await;
    let title = format!("MuseAIX v{version}");
    if !version.is_empty()
      && !locked
        .store
        .notifications
        .iter()
        .any(|n| n.kind == "update" && n.title == title)
    {
      locked.store.notifications.insert(
        0,
        NotificationRecord {
          id: Uuid::new_v4().to_string(),
          created_at_ms: now_ms(),
          kind: "update".to_string(),
          title,
          body: String::new(),
          provider_id: None,
          account_uuid: None,
          group_id: None,
          read: false,
        },
      );
      prune_notifications(&mut locked.store.notifications);
      locked.persist_or_notify(MessageWrites::Unchanged);
    }
    Self::center_state(&locked.store.notifications)
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  fn entry(id: &str, read: bool) -> NotificationRecord {
    NotificationRecord {
      id: id.to_string(),
      created_at_ms: 0,
      kind: "group".to_string(),
      title: id.to_string(),
      body: String::new(),
      provider_id: None,
      account_uuid: None,
      group_id: None,
      read,
    }
  }

  #[test]
  fn prune_drops_oldest_read_first() {
    let mut items: Vec<NotificationRecord> = (0..MAX_NOTIFICATIONS + 2)
      .map(|i| entry(&i.to_string(), i == MAX_NOTIFICATIONS))
      .collect();
    prune_notifications(&mut items);
    assert_eq!(items.len(), MAX_NOTIFICATIONS);
    // The single read entry (near the tail) and then the oldest go first;
    // the newest entries survive.
    assert!(items.iter().all(|n| !n.read));
    assert_eq!(items[0].id, "0");
    assert!(!items.iter().any(|n| n.id == (MAX_NOTIFICATIONS + 1).to_string()));
  }
}
