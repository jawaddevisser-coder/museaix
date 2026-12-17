//! SLOT-01 Slot Keeper (Android).
//!
//! The in-process periodic silent sync (`trigger_silent_sync`) only runs
//! while the app process is alive. Slot Keeper is the opt-in Android
//! background counterpart: a WorkManager periodic worker periodically
//! evaluates a non-secret snapshot of account-slot health (session
//! logged-out, quota depleted, cookie expiry) and warns the user via a
//! system notification when a slot needs attention.
//!
//! Transparency / limits:
//! - Default off; only enabled from settings by the user.
//! - Interval is clamped to the WorkManager periodic minimum (15 min)
//!   and at most 24 h. Android may delay runs (Doze, battery saver,
//!   app standby); runs are never guaranteed on time.
//! - The worker cannot refresh sessions or quota (that needs the app,
//!   webviews and credentials); it evaluates the last snapshot the app
//!   handed over. The snapshot is refreshed whenever the user toggles
//!   the setting and on every app start while enabled (frontend calls
//!   `set_slot_keeper` with the stored values after snapshot load).
//! - The snapshot contains no cookies, tokens or message content.

use super::*;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SlotKeeperStatus {
  pub supported: bool,
  pub enabled: bool,
  pub interval_mins: u16,
  pub last_run_ms: Option<u64>,
  pub last_result: Option<String>,
  pub next_run_estimate_ms: Option<u64>,
}

pub(crate) fn clamp_slot_keeper_interval_mins(mins: u16) -> u16 {
  // WorkManager periodic work has a hard 15-minute minimum.
  mins.clamp(15, 24 * 60)
}

impl SessionManager {
  #[cfg(target_os = "android")]
  async fn slot_keeper_snapshot_accounts(
    &self,
  ) -> Vec<crate::platform::mobile::SlotKeeperAccountSnapshot> {
    {
      let locked = self.inner.lock().await;
      locked
        .store
        .accounts
        .iter()
        .map(|acc| {
          let provider_label = resolve_provider(&acc.provider_id)
            .map(|s| s.info.short_name)
            .unwrap_or_else(|| acc.provider_id.as_str().to_string());
          crate::platform::mobile::SlotKeeperAccountSnapshot {
            alias: acc.alias.clone(),
            provider_label,
            logged_out: acc.auth_state == AuthState::LoggedOut,
            quota_depleted: evaluate_account_quota(acc).depleted,
            cookie_expires_at_ms: acc.cookie_expires_at_ms,
          }
        })
        .collect()
    }
  }

  pub async fn set_slot_keeper(
    &self,
    app: &AppHandle,
    enabled: bool,
    interval_mins: u16,
  ) -> Result<SlotKeeperStatus, String> {
    let interval_mins = clamp_slot_keeper_interval_mins(interval_mins);
    {
      let mut locked = self.inner.lock().await;
      locked.store.settings.slot_keeper_enabled = enabled;
      locked.store.settings.slot_keeper_interval_mins = interval_mins;
      locked.persist_metadata()?;
    }
    self.mark_store_dirty();

    #[cfg(target_os = "android")]
    {
      let accounts = if enabled {
        self.slot_keeper_snapshot_accounts().await
      } else {
        Vec::new()
      };
      let resp = crate::platform::mobile::configure_slot_keeper(
        app,
        enabled,
        interval_mins as u32,
        accounts,
      )
      .await?;
      Ok(SlotKeeperStatus {
        supported: true,
        enabled: resp.enabled,
        interval_mins: clamp_slot_keeper_interval_mins(resp.interval_mins as u16),
        last_run_ms: resp.last_run_ms,
        last_result: resp.last_result,
        next_run_estimate_ms: resp.next_run_estimate_ms,
      })
    }
    #[cfg(not(target_os = "android"))]
    {
      let _ = app;
      Ok(SlotKeeperStatus {
        supported: false,
        enabled,
        interval_mins,
        last_run_ms: None,
        last_result: None,
        next_run_estimate_ms: None,
      })
    }
  }

  pub async fn slot_keeper_status(
    &self,
    app: &AppHandle,
  ) -> Result<SlotKeeperStatus, String> {
    let (enabled, interval_mins) = {
      let locked = self.inner.lock().await;
      (
        locked.store.settings.slot_keeper_enabled,
        clamp_slot_keeper_interval_mins(locked.store.settings.slot_keeper_interval_mins),
      )
    };
    #[cfg(target_os = "android")]
    {
      let resp = crate::platform::mobile::slot_keeper_status(app).await?;
      Ok(SlotKeeperStatus {
        supported: true,
        // Stored settings are the source of truth for user intent; the
        // worker prefs mirror them after every configure call.
        enabled,
        interval_mins,
        last_run_ms: resp.last_run_ms,
        last_result: resp.last_result,
        next_run_estimate_ms: resp.next_run_estimate_ms,
      })
    }
    #[cfg(not(target_os = "android"))]
    {
      let _ = app;
      Ok(SlotKeeperStatus {
        supported: false,
        enabled,
        interval_mins,
        last_run_ms: None,
        last_result: None,
        next_run_estimate_ms: None,
      })
    }
  }
}

#[cfg(test)]
mod slot_keeper_tests {
  use super::clamp_slot_keeper_interval_mins;

  #[test]
  fn interval_is_clamped_to_workmanager_limits() {
    assert_eq!(clamp_slot_keeper_interval_mins(0), 15);
    assert_eq!(clamp_slot_keeper_interval_mins(5), 15);
    assert_eq!(clamp_slot_keeper_interval_mins(60), 60);
    assert_eq!(clamp_slot_keeper_interval_mins(10_000), 24 * 60);
  }
}
