use anyhow::{Context, Result};
use std::fs::File;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use zip::write::SimpleFileOptions;
use zip::{ZipArchive, ZipWriter};

pub async fn create_backup_with_pool(
    pool: &sqlx::SqlitePool,
    profile: &Path,
    dest: &Path,
) -> Result<()> {
    let tmp_dir = tempfile::tempdir().context("create temp dir for consistent sqlite snapshot")?;
    let snapshot_db = tmp_dir.path().join("estatetrace.db");
    estatetrace_db::vacuum_into(pool, &snapshot_db).await?;
    write_backup_zip(&snapshot_db, profile, dest)
}

#[cfg(test)]
pub fn create_backup(profile: &Path, dest: &Path) -> Result<()> {
    write_backup_zip(&profile.join("estatetrace.db"), profile, dest)
}

fn write_backup_zip(db_path: &Path, profile: &Path, dest: &Path) -> Result<()> {
    if let Some(parent) = dest.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let file = File::create(dest).with_context(|| format!("create {}", dest.display()))?;
    let mut zip = ZipWriter::new(file);
    let opts = SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Deflated);

    if db_path.exists() {
        add_file(&mut zip, db_path, "estatetrace.db", opts)?;
    }

    let settings = profile.join("settings.json");
    if settings.exists() {
        add_file(&mut zip, &settings, "settings.json", opts)?;
    }
    let service_tags = profile.join("service_tags.json");
    if service_tags.exists() {
        add_file(&mut zip, &service_tags, "service_tags.json", opts)?;
    }

    add_dir(&mut zip, &profile.join("packs"), "packs", opts)?;
    add_dir(&mut zip, &profile.join("themes"), "themes", opts)?;

    zip.finish()?;
    Ok(())
}

fn add_file(
    zip: &mut ZipWriter<File>,
    path: &Path,
    name: &str,
    opts: SimpleFileOptions,
) -> Result<()> {
    zip.start_file(name, opts)?;
    let mut f = File::open(path)?;
    let mut buf = Vec::new();
    f.read_to_end(&mut buf)?;
    zip.write_all(&buf)?;
    Ok(())
}

fn add_dir(
    zip: &mut ZipWriter<File>,
    dir: &Path,
    prefix: &str,
    opts: SimpleFileOptions,
) -> Result<()> {
    if !dir.exists() {
        return Ok(());
    }
    for entry in walkdir(dir)? {
        let rel = entry.strip_prefix(dir)?;
        let name = format!("{}/{}", prefix, rel.to_string_lossy().replace('\\', "/"));
        if entry.is_file() {
            add_file(zip, &entry, &name, opts)?;
        }
    }
    Ok(())
}

fn walkdir(dir: &Path) -> Result<Vec<PathBuf>> {
    let mut out = Vec::new();
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        if path.is_dir() {
            out.extend(walkdir(&path)?);
        } else {
            out.push(path);
        }
    }
    Ok(out)
}

/// Restore `archive` into `dest_profile`.
///
/// The whole archive is validated first (opens, every entry safe and readable, a database entry
/// is present and passes SQLite's integrity check) by extracting it into a staging directory.
/// Only then are the stale `-wal`/`-shm` sidecars removed and the staged files copied in, so an
/// invalid archive leaves the destination byte-identical (review M11, spec AC-M11).
pub fn restore_backup(archive: &Path, dest_profile: &Path) -> Result<()> {
    let staging = tempfile::tempdir().context("create staging directory for restore")?;
    let file = File::open(archive).with_context(|| format!("open {}", archive.display()))?;
    let mut zip = ZipArchive::new(file).context("read backup archive")?;
    for i in 0..zip.len() {
        let mut entry = zip.by_index(i)?;
        let name = entry
            .enclosed_name()
            .ok_or_else(|| anyhow::anyhow!("unsafe path in archive"))?;
        let outpath = staging.path().join(name);
        if entry.is_dir() {
            std::fs::create_dir_all(&outpath)?;
            continue;
        }
        if let Some(parent) = outpath.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let mut outfile = File::create(&outpath)?;
        // Reading to the end also verifies the entry's CRC.
        std::io::copy(&mut entry, &mut outfile)
            .with_context(|| format!("extract {}", entry.name()))?;
    }
    let staged_db = staging.path().join("estatetrace.db");
    if !staged_db.is_file() {
        anyhow::bail!("backup archive has no estatetrace.db");
    }
    // Check a throwaway copy: opening a WAL-mode database can rewrite its header, and the
    // restored file must stay byte-identical to the archived one.
    let scratch = tempfile::tempdir().context("create scratch directory for integrity check")?;
    let checked_db = scratch.path().join("estatetrace.db");
    std::fs::copy(&staged_db, &checked_db)?;
    check_sqlite_integrity(&checked_db)?;

    // Validation passed. Phase 1 only adds new, uniquely named temp files next to their final
    // paths, so any failure here (disk full, a path that cannot be created) leaves every live
    // file and the sidecars exactly as they were.
    std::fs::create_dir_all(dest_profile)?;
    let mut planned: Vec<(PathBuf, PathBuf)> = Vec::new(); // (temp, final)
    if let Err(e) = copy_staged_to_temps(staging.path(), dest_profile, &mut planned) {
        for (tmp, _) in &planned {
            let _ = std::fs::remove_file(tmp);
        }
        return Err(e);
    }
    // Phase 2: remove stale SQLite WAL/SHM sidecars so they cannot corrupt a restored database.
    for sidecar in ["estatetrace.db-wal", "estatetrace.db-shm"] {
        let p = dest_profile.join(sidecar);
        if p.exists() {
            let _ = std::fs::remove_file(p);
        }
    }
    // Phase 3: rename each temp over its live file. Not atomic as a set: a rename failing midway
    // leaves the files already renamed restored and the rest old. Each rename is atomic per file
    // and cannot fail for lack of space, so the window is small but not zero.
    for (i, (tmp, dest)) in planned.iter().enumerate() {
        if let Err(e) = std::fs::rename(tmp, dest) {
            for (rest, _) in &planned[i..] {
                let _ = std::fs::remove_file(rest);
            }
            return Err(anyhow::Error::new(e).context(format!("restore {}", dest.display())));
        }
    }
    Ok(())
}

/// Copy every staged file to a unique temp name beside its destination.
fn copy_staged_to_temps(
    staging: &Path,
    dest_profile: &Path,
    planned: &mut Vec<(PathBuf, PathBuf)>,
) -> Result<()> {
    for (n, staged) in walkdir(staging)?.into_iter().enumerate() {
        let rel = staged.strip_prefix(staging)?;
        let outpath = dest_profile.join(rel);
        if let Some(parent) = outpath.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let file_name = outpath
            .file_name()
            .map(|f| f.to_string_lossy().into_owned())
            .unwrap_or_default();
        let tmp = outpath.with_file_name(format!("{file_name}.restore-{}-{n}.tmp", std::process::id()));
        planned.push((tmp.clone(), outpath.clone()));
        std::fs::copy(&staged, &tmp).with_context(|| format!("restore {}", outpath.display()))?;
    }
    Ok(())
}

/// Open the staged database and run `PRAGMA integrity_check`. Runs on its own thread with its own
/// runtime: `restore_backup` is synchronous but is called from inside `#[tokio::main]`, where a
/// nested `block_on` would panic.
fn check_sqlite_integrity(db_path: &Path) -> Result<()> {
    use sqlx::sqlite::SqliteConnectOptions;
    use sqlx::Connection;

    let path = db_path.to_path_buf();
    std::thread::spawn(move || -> Result<()> {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        rt.block_on(async {
            let options = SqliteConnectOptions::new()
                .filename(&path)
                .create_if_missing(false);
            let mut conn = sqlx::SqliteConnection::connect_with(&options)
                .await
                .context("backup database is not a readable SQLite file")?;
            let rows: Vec<(String,)> = sqlx::query_as("PRAGMA integrity_check")
                .fetch_all(&mut conn)
                .await
                .context("backup database failed its integrity check")?;
            let _ = conn.close().await;
            if rows.len() == 1 && rows[0].0 == "ok" {
                Ok(())
            } else {
                anyhow::bail!("backup database failed its integrity check: {rows:?}")
            }
        })
    })
    .join()
    .map_err(|_| anyhow::anyhow!("database integrity check panicked"))?
}

#[cfg(test)]
mod tests {
    use super::*;
    use estatetrace_core::SettingsDoc;
    use serde_json::json;
    use std::fs;
    use std::io::Read;

    /// A real (empty) SQLite file; restore refuses an archive whose database is not one.
    fn minimal_sqlite_db() -> Vec<u8> {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("min.db");
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        rt.block_on(async {
            let pool = estatetrace_db::open_db(&path).await.unwrap();
            pool.close().await;
        });
        fs::read(&path).unwrap()
    }

    fn write_profile(profile: &Path) {
        fs::create_dir_all(profile.join("packs")).unwrap();
        fs::create_dir_all(profile.join("themes")).unwrap();
        fs::write(profile.join("estatetrace.db"), minimal_sqlite_db()).unwrap();

        let settings = SettingsDoc {
            scan_interval_minutes: 30,
            operations_timezone: Some("America/Chicago".into()),
            chat_history_enabled: false,
            retention: json!({}),
            production_mappings: json!({}),
            servicenow: Some(json!({
                "instance_url": "https://example.service-now.com",
                "username": "svc.estatetrace"
            })),
            chat: Some(json!({
                "gateway_url": "https://apim.example/openai",
                "deployment": "gpt",
                "header_name": "Ocp-Apim-Subscription-Key"
            })),
            theme_path: Some("themes/company.yaml".into()),
            ownership: None,
            scan_guards: Default::default(),
            network_eval: Default::default(),
        };
        let text = serde_json::to_string_pretty(&settings).unwrap();
        assert!(!text.to_ascii_lowercase().contains("password"));
        fs::write(profile.join("settings.json"), text).unwrap();
        fs::write(
            profile.join("themes/company.yaml"),
            "name: Company\naccent: \"#0b6e4f\"\n",
        )
        .unwrap();
        fs::write(profile.join("packs/pilot.json"), "{}").unwrap();
    }

    #[test]
    fn ac06_backup_restore_roundtrip_preserves_settings_and_theme() {
        let src = tempfile::tempdir().unwrap();
        let dest_profile = tempfile::tempdir().unwrap();
        write_profile(src.path());

        let archive = src.path().join("backups/test.zip");
        fs::create_dir_all(archive.parent().unwrap()).unwrap();
        create_backup(src.path(), &archive).unwrap();

        let file = fs::File::open(&archive).unwrap();
        let mut zip = ZipArchive::new(file).unwrap();
        let mut names = Vec::new();
        for i in 0..zip.len() {
            let mut f = zip.by_index(i).unwrap();
            names.push(f.name().to_string());
            let mut buf = String::new();
            let _ = f.read_to_string(&mut buf);
            let lower = buf.to_ascii_lowercase();
            assert!(
                !lower.contains("password") && !lower.contains("\"key\":"),
                "backup blob leaked secret-like field in {}",
                f.name()
            );
        }
        assert!(names.iter().any(|n| n == "settings.json"));
        assert!(names.iter().any(|n| n.starts_with("themes/")));
        assert!(names.iter().any(|n| n.starts_with("packs/")));

        restore_backup(&archive, dest_profile.path()).unwrap();
        let restored = fs::read_to_string(dest_profile.path().join("settings.json")).unwrap();
        let doc: SettingsDoc = serde_json::from_str(&restored).unwrap();
        assert_eq!(doc.scan_interval_minutes, 30);
        assert_eq!(
            doc.operations_timezone.as_deref(),
            Some("America/Chicago")
        );
        assert!(dest_profile.path().join("themes/company.yaml").exists());
        assert!(dest_profile.path().join("packs/pilot.json").exists());
    }
}

#[cfg(test)]
mod restore_validation_tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::fs;

    /// Every file under `root` with its bytes, keyed by relative path.
    fn snapshot(root: &Path) -> BTreeMap<String, Vec<u8>> {
        walkdir(root)
            .unwrap()
            .into_iter()
            .map(|p| {
                let rel = p.strip_prefix(root).unwrap().to_string_lossy().replace('\\', "/");
                (rel, fs::read(&p).unwrap())
            })
            .collect()
    }

    fn live_profile() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("estatetrace.db"), b"live-db-bytes").unwrap();
        fs::write(dir.path().join("estatetrace.db-wal"), b"live-wal-bytes").unwrap();
        fs::write(dir.path().join("estatetrace.db-shm"), b"live-shm-bytes").unwrap();
        fs::write(dir.path().join("settings.json"), b"{\"live\":true}").unwrap();
        dir
    }

    fn zip_with(path: &Path, entries: &[(&str, &[u8])]) {
        let mut zip = ZipWriter::new(File::create(path).unwrap());
        for (name, bytes) in entries {
            zip.start_file(*name, SimpleFileOptions::default()).unwrap();
            zip.write_all(bytes).unwrap();
        }
        zip.finish().unwrap();
    }

    // AC-M11: a missing archive leaves the profile and its sidecars byte-identical.
    #[test]
    fn m11_missing_archive_leaves_profile_untouched() {
        let profile = live_profile();
        let before = snapshot(profile.path());
        let archive = profile.path().join("backups/nope.zip");

        assert!(restore_backup(&archive, profile.path()).is_err());

        assert_eq!(snapshot(profile.path()), before);
    }

    // AC-M11: a file that is not a zip leaves the profile untouched.
    #[test]
    fn m11_corrupt_archive_leaves_profile_untouched() {
        let profile = live_profile();
        let scratch = tempfile::tempdir().unwrap();
        let archive = scratch.path().join("bad.zip");
        fs::write(&archive, b"this is not a zip archive").unwrap();
        let before = snapshot(profile.path());

        assert!(restore_backup(&archive, profile.path()).is_err());

        assert_eq!(snapshot(profile.path()), before);
    }

    // AC-M11: a zip whose database is not SQLite is refused before anything is touched.
    #[test]
    fn m11_archive_with_corrupt_database_leaves_profile_untouched() {
        let profile = live_profile();
        let scratch = tempfile::tempdir().unwrap();
        let archive = scratch.path().join("garbage-db.zip");
        zip_with(
            &archive,
            &[("estatetrace.db", b"definitely not sqlite, and long enough to look like a file"), ("settings.json", b"{}")],
        );
        let before = snapshot(profile.path());

        assert!(restore_backup(&archive, profile.path()).is_err());

        assert_eq!(snapshot(profile.path()), before);
    }

    // AC-M11: a zip without the database entry is refused.
    #[test]
    fn m11_archive_without_database_leaves_profile_untouched() {
        let profile = live_profile();
        let scratch = tempfile::tempdir().unwrap();
        let archive = scratch.path().join("no-db.zip");
        zip_with(&archive, &[("settings.json", b"{}")]);
        let before = snapshot(profile.path());

        assert!(restore_backup(&archive, profile.path()).is_err());

        assert_eq!(snapshot(profile.path()), before);
    }

    // AC-M11: a valid archive restores fully, replaces stale sidecars, and works from inside an
    // async runtime (the CLI calls it from `#[tokio::main]`).
    #[tokio::test]
    async fn m11_valid_archive_restores_fully_and_drops_stale_sidecars() {
        let src = tempfile::tempdir().unwrap();
        let src_pool = estatetrace_db::open_db(&src.path().join("estatetrace.db")).await.unwrap();
        fs::write(src.path().join("settings.json"), b"{\"restored\":true}").unwrap();
        let scratch = tempfile::tempdir().unwrap();
        let archive = scratch.path().join("good.zip");
        create_backup_with_pool(&src_pool, src.path(), &archive).await.unwrap();
        src_pool.close().await;
        let profile = live_profile();

        restore_backup(&archive, profile.path()).unwrap();

        assert_eq!(
            fs::read(profile.path().join("settings.json")).unwrap(),
            b"{\"restored\":true}"
        );
        assert!(!profile.path().join("estatetrace.db-wal").exists());
        assert!(!profile.path().join("estatetrace.db-shm").exists());
        // The restored database opens and migrates.
        let pool = estatetrace_db::open_db(&profile.path().join("estatetrace.db")).await.unwrap();
        let migrations: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM schema_migrations")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert!(migrations.0 > 0);
        pool.close().await;
    }

    // R10: a copy that fails in the staging phase must leave the live profile (db, sidecars)
    // byte-identical and no temp files behind.
    #[tokio::test]
    async fn r10_failed_restore_copy_leaves_live_profile_untouched() {
        let src = tempfile::tempdir().unwrap();
        let src_pool = estatetrace_db::open_db(&src.path().join("estatetrace.db")).await.unwrap();
        src_pool.close().await;
        let db_bytes = fs::read(src.path().join("estatetrace.db")).unwrap();
        let scratch = tempfile::tempdir().unwrap();
        let archive = scratch.path().join("blocked.zip");
        zip_with(&archive, &[("estatetrace.db", &db_bytes), ("sub/x.txt", b"x")]);
        let profile = live_profile();
        // `sub` is a file in the live profile, so `sub/x.txt` cannot be placed.
        fs::write(profile.path().join("sub"), b"in-the-way").unwrap();
        let before = snapshot(profile.path());

        assert!(restore_backup(&archive, profile.path()).is_err());

        assert_eq!(snapshot(profile.path()), before);
    }
}
