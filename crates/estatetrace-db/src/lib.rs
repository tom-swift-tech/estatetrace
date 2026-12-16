//! SQLite persistence for EstateTrace.

mod repo;

pub use repo::*;

use anyhow::{Context, Result};
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions};
use sqlx::SqlitePool;
use std::path::Path;
use std::str::FromStr;

pub async fn open_db(path: &Path) -> Result<SqlitePool> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let url = format!("sqlite://{}?mode=rwc", path.display());
    let options = SqliteConnectOptions::from_str(&url)?
        .create_if_missing(true)
        .journal_mode(SqliteJournalMode::Wal)
        .foreign_keys(true);

    let pool = SqlitePoolOptions::new()
        .max_connections(5)
        .connect_with(options)
        .await
        .with_context(|| format!("open sqlite {}", path.display()))?;

    migrate(&pool).await?;
    Ok(pool)
}

pub async fn migrate(pool: &SqlitePool) -> Result<()> {
    let sql = include_str!("../migrations/001_init.sql");
    // Execute statement-by-statement for SQLite compatibility.
    for stmt in split_sql(sql) {
        sqlx::query(stmt).execute(pool).await.with_context(|| {
            format!("migration statement failed: {}", &stmt[..stmt.len().min(80)])
        })?;
    }
    // Upgrade legacy policy_packs table that used `id TEXT PRIMARY KEY` instead of `(id, revision)`.
    let rev_pk: Option<(i64,)> = sqlx::query_as(
        "SELECT pk FROM pragma_table_info('policy_packs') WHERE name = 'revision'",
    )
    .fetch_optional(pool)
    .await?;
    if rev_pk.map(|r| r.0).unwrap_or(0) == 0 {
        let mut tx = pool.begin().await?;
        sqlx::query(
            "CREATE TABLE policy_packs_new (
                id TEXT NOT NULL,
                name TEXT NOT NULL,
                revision TEXT NOT NULL,
                owner TEXT,
                activated INTEGER NOT NULL DEFAULT 0,
                reviewed_by TEXT,
                content_json TEXT NOT NULL,
                created_at TEXT NOT NULL,
                PRIMARY KEY (id, revision)
            )",
        )
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "INSERT INTO policy_packs_new (id, name, revision, owner, activated, reviewed_by, content_json, created_at)
             SELECT id, name, revision, owner, activated, reviewed_by, content_json, created_at FROM policy_packs",
        )
        .execute(&mut *tx)
        .await?;
        sqlx::query("DROP TABLE policy_packs").execute(&mut *tx).await?;
        sqlx::query("ALTER TABLE policy_packs_new RENAME TO policy_packs")
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
    }
    Ok(())
}

fn split_sql(sql: &str) -> Vec<&str> {
    sql.split(';')
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.starts_with("--"))
        .collect()
}

pub async fn meta_get(pool: &SqlitePool, key: &str) -> Result<Option<String>> {
    let row: Option<(String,)> = sqlx::query_as("SELECT value FROM meta WHERE key = ?")
        .bind(key)
        .fetch_optional(pool)
        .await?;
    Ok(row.map(|r| r.0))
}

pub async fn meta_set(pool: &SqlitePool, key: &str, value: &str) -> Result<()> {
    sqlx::query(
        "INSERT INTO meta(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
    )
    .bind(key)
    .bind(value)
    .execute(pool)
    .await?;
    Ok(())
}

/// Produce a consistent, standalone SQLite snapshot file using `VACUUM INTO`.
pub async fn vacuum_into(pool: &SqlitePool, dest: &Path) -> Result<()> {
    if dest.exists() {
        let _ = std::fs::remove_file(dest);
    }
    let path_str = dest.to_string_lossy().replace('\'', "''");
    let sql = format!("VACUUM INTO '{path_str}'");
    sqlx::query(&sql)
        .execute(pool)
        .await
        .with_context(|| format!("VACUUM INTO {}", dest.display()))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn policy_packs_allow_multiple_revisions() {
        let dir = tempfile::tempdir().expect("tempdir");
        let pool = open_db(&dir.path().join("test.db")).await.expect("open_db");
        let content = serde_json::json!({ "controls": [] });
        save_policy_pack(&pool, "PACK-1", "Pack", "1", None, Some("op"), true, &content)
            .await
            .expect("rev 1");
        save_policy_pack(&pool, "PACK-1", "Pack", "2", None, Some("op"), true, &content)
            .await
            .expect("rev 2");
        let packs = list_policy_packs(&pool).await.expect("list");
        assert_eq!(packs.len(), 2);
    }
}