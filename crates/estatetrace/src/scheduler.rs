use crate::scan;
use crate::state::AppState;
use chrono::Utc;
use estatetrace_db as db;
use estatetrace_integrations::{ServiceNowClient, ServiceNowConfig};
use serde_json::Value;
use std::time::Duration;
use tracing::{info, warn};

/// Spawn background periodic tasks for Azure inventory scans (AZ-02)
/// and ServiceNow operations queue refreshes (INT-03).
pub fn start(state: AppState) {
    spawn_scan_loop(state.clone());
    spawn_servicenow_loop(state);
}

/// Sleep between runs: a stored interval is untrusted (hand-edited settings.json), so the
/// multiply saturates and the floor is 5 minutes (matches the API's accepted range).
fn interval_sleep(mins: u64) -> Duration {
    Duration::from_secs(mins.max(5).saturating_mul(60))
}

fn spawn_scan_loop(state: AppState) {
    tokio::spawn(async move {
        loop {
            let mins = state.settings.read().await.scan_interval_minutes;
            if mins == 0 {
                tokio::time::sleep(Duration::from_secs(60)).await;
                continue;
            }
            tokio::time::sleep(interval_sleep(mins)).await;

            let tracked = db::tracked_subscription_ids(&state.pool)
                .await
                .unwrap_or_default();
            if tracked.is_empty() {
                continue;
            }
            info!("scheduled inventory scan starting ({} tracked subscriptions)", tracked.len());
            if let Err(e) = scan::run_scan(&state).await {
                warn!("scheduled inventory scan failed: {e}");
            }
        }
    });
}

fn spawn_servicenow_loop(state: AppState) {
    tokio::spawn(async move {
        loop {
            let cfg_opt: Option<ServiceNowConfig> = {
                let s = state.settings.read().await;
                s.servicenow
                    .clone()
                    .and_then(|v| serde_json::from_value(v).ok())
            };

            let Some(cfg) = cfg_opt else {
                tokio::time::sleep(Duration::from_secs(60)).await;
                continue;
            };

            let interval_mins = cfg.refresh_interval_minutes;
            tokio::time::sleep(interval_sleep(interval_mins)).await;

            let client = match ServiceNowClient::from_stored(cfg) {
                Ok(c) => c,
                Err(_) => continue,
            };

            match client.refresh_queues(Utc::now()).await {
                Ok(snap) => {
                    let instance = client.config.instance_url.clone();
                    let instant = snap.refresh_instant.to_rfc3339();
                    for (name, tickets, err_key) in [
                        ("executed", snap.executed.as_slice(), "executed"),
                        ("scheduled_today", snap.scheduled_today.as_slice(), "scheduled_today"),
                        (
                            "high_priority_incidents",
                            snap.high_priority_incidents.as_slice(),
                            "high_priority_incidents",
                        ),
                    ] {
                        let failed = snap.errors.contains_key(err_key);
                        if failed {
                            let has_cache = !db::get_queue_cache(&state.pool, name)
                                .await
                                .unwrap_or_default()
                                .is_empty();
                            let _ = db::set_queue_meta(
                                &state.pool,
                                name,
                                None,
                                has_cache,
                                !has_cache,
                                snap.errors.get(err_key).map(|s| s.as_str()),
                            )
                            .await;
                        } else {
                            let rows: Vec<(String, Value)> = tickets
                                .iter()
                                .map(|t| {
                                    (t.sys_id.clone(), serde_json::to_value(t).unwrap_or(Value::Null))
                                })
                                .collect();
                            let _ = db::replace_queue_cache(
                                &state.pool,
                                name,
                                &instance,
                                &instant,
                                &rows,
                            )
                            .await;
                            let _ = db::set_queue_meta(
                                &state.pool,
                                name,
                                Some(&instant),
                                false,
                                false,
                                None,
                            )
                            .await;
                        }
                    }
                    let _ = db::set_queues_truncated(&state.pool, snap.truncated).await;
                    info!("scheduled ServiceNow queue refresh completed");
                }
                Err(e) => {
                    warn!("scheduled ServiceNow queue refresh failed: {e}");
                }
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn m15_interval_sleep_never_overflows_and_has_a_five_minute_floor() {
        assert_eq!(interval_sleep(u64::MAX), Duration::from_secs(u64::MAX));
        assert_eq!(interval_sleep(0), Duration::from_secs(300));
        assert_eq!(interval_sleep(1), Duration::from_secs(300));
        assert_eq!(interval_sleep(5), Duration::from_secs(300));
        assert_eq!(interval_sleep(60), Duration::from_secs(3600));
    }
}
