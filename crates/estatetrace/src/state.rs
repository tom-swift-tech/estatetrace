use crate::profile::profile_dir;
use anyhow::Result;
use estatetrace_core::SettingsDoc;
use sqlx::SqlitePool;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::sync::RwLock;
use uuid::Uuid;

#[derive(Clone)]
pub struct AppState {
    pub pool: SqlitePool,
    pub profile: PathBuf,
    pub session_token: String,
    pub bind_port: Option<u16>,
    pub settings: Arc<RwLock<SettingsDoc>>,
    pub scan_lock: Arc<tokio::sync::Mutex<()>>,
}

impl AppState {
    pub async fn bootstrap() -> Result<Self> {
        Self::bootstrap_in(profile_dir()?).await
    }

    pub async fn bootstrap_in(profile: PathBuf) -> Result<Self> {
        std::fs::create_dir_all(&profile)?;
        std::fs::create_dir_all(profile.join("packs"))?;
        std::fs::create_dir_all(profile.join("themes"))?;
        std::fs::create_dir_all(profile.join("backups"))?;
        let pool = estatetrace_db::open_db(&profile.join("estatetrace.db")).await?;
        let settings = load_settings_from(&profile.join("settings.json"))?;
        // Ephemeral per-process session token so it is never written to SQLite or backups.
        let session_token = Uuid::new_v4().to_string();
        Ok(Self {
            pool,
            profile,
            session_token,
            bind_port: None,
            settings: Arc::new(RwLock::new(settings)),
            scan_lock: Arc::new(tokio::sync::Mutex::new(())),
        })
    }
}

fn load_settings_from(path: &Path) -> Result<SettingsDoc> {
    if path.exists() {
        let text = std::fs::read_to_string(path)?;
        match serde_json::from_str(&text) {
            Ok(s) => Ok(s),
            Err(e) => {
                // L2: never silently discard operator settings. Quarantine the unreadable
                // file (millisecond stamp so two bad starts in a second keep both), then
                // start from defaults and write a fresh valid file.
                let stamp = chrono::Utc::now().format("%Y%m%dT%H%M%S%3fZ");
                let quarantine = path.with_file_name(format!("settings.json.corrupt-{stamp}"));
                match std::fs::rename(path, &quarantine) {
                    Ok(()) => tracing::warn!(
                        "settings.json is not valid ({e}); moved to {} and reset to defaults",
                        quarantine.display()
                    ),
                    Err(re) => tracing::warn!(
                        "settings.json is not valid ({e}) and could not be quarantined ({re}); using defaults"
                    ),
                }
                let s = SettingsDoc::default();
                write_atomic(path, &serde_json::to_string_pretty(&s)?)?;
                Ok(s)
            }
        }
    } else {
        let s = SettingsDoc::default();
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        write_atomic(path, &serde_json::to_string_pretty(&s)?)?;
        Ok(s)
    }
}

pub async fn save_settings(state: &AppState) -> Result<()> {
    let path = state.profile.join("settings.json");
    let s = state.settings.read().await.clone();
    write_atomic(&path, &serde_json::to_string_pretty(&s)?)?;
    Ok(())
}

/// Temp file + rename so a crash mid-write cannot leave a truncated settings.json (L2).
/// The temp file is a sibling so the rename stays on one volume; it replaces the target.
fn write_atomic(path: &Path, contents: &str) -> Result<()> {
    let tmp = path.with_file_name("settings.json.tmp");
    let result = std::fs::write(&tmp, contents).and_then(|()| std::fs::rename(&tmp, path));
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    Ok(result?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn l2_corrupt_settings_are_quarantined_not_overwritten() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(dir.path().join("settings.json"), "{ not json").expect("seed");
        let state = AppState::bootstrap_in(dir.path().to_path_buf())
            .await
            .expect("bootstrap");
        assert_eq!(state.settings.read().await.scan_interval_minutes, 60);
        let kept: Vec<_> = std::fs::read_dir(dir.path())
            .expect("read_dir")
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n.starts_with("settings.json.corrupt-"))
            .collect();
        assert_eq!(kept.len(), 1, "{kept:?}");
        let preserved =
            std::fs::read_to_string(dir.path().join(&kept[0])).expect("read quarantined");
        assert_eq!(preserved, "{ not json");
        // A fresh, valid settings.json replaces it.
        let text = std::fs::read_to_string(dir.path().join("settings.json")).expect("read");
        assert!(serde_json::from_str::<SettingsDoc>(&text).is_ok());
    }

    #[tokio::test]
    async fn l2_save_goes_through_a_temp_file_and_rename() {
        let dir = tempfile::tempdir().expect("tempdir");
        let state = AppState::bootstrap_in(dir.path().to_path_buf())
            .await
            .expect("bootstrap");
        let before = std::fs::read_to_string(dir.path().join("settings.json")).expect("read");
        // Block the temp path with a directory: an atomic save must fail and leave the
        // real file untouched; a direct overwrite would succeed.
        std::fs::create_dir(dir.path().join("settings.json.tmp")).expect("block tmp");
        state.settings.write().await.chat_history_enabled = true;
        assert!(save_settings(&state).await.is_err());
        let after = std::fs::read_to_string(dir.path().join("settings.json")).expect("read");
        assert_eq!(before, after);
        // Normal save: new content lands and no temp file is left behind.
        std::fs::remove_dir(dir.path().join("settings.json.tmp")).expect("unblock");
        save_settings(&state).await.expect("save");
        let saved: SettingsDoc = serde_json::from_str(
            &std::fs::read_to_string(dir.path().join("settings.json")).expect("read"),
        )
        .expect("parse");
        assert!(saved.chat_history_enabled);
        assert!(!dir.path().join("settings.json.tmp").exists());
    }
}
