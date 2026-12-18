//! Regression tests for the 2026-12-18 review findings in the db crate (M4, M5, M6, L3, L4, L7a, L8).

use chrono::{DateTime, Utc};
use estatetrace_core::*;
use estatetrace_db as db;
use serde_json::json;
use std::time::Duration;

// M4: a completed network-exposure run must not become the resource-graph cutoff.
#[tokio::test]
async fn m4_last_finished_scan_ignores_network_exposure_runs() {
    let dir = tempfile::tempdir().unwrap();
    let pool = db::open_db(&dir.path().join("m4.db")).await.unwrap();

    let rg = db::create_scan_run(&pool, "azure_resource_graph").await.unwrap();
    db::finish_scan_run(&pool, &rg, "complete", None).await.unwrap();
    tokio::time::sleep(Duration::from_millis(20)).await;
    let net = db::create_scan_run(&pool, "azure_network_exposure").await.unwrap();
    db::finish_scan_run(&pool, &net, "complete", None).await.unwrap();

    let (rg_started,): (String,) = sqlx::query_as("SELECT started_at FROM scan_runs WHERE id = ?")
        .bind(&rg)
        .fetch_one(&pool)
        .await
        .unwrap();
    let expected = DateTime::parse_from_rfc3339(&rg_started).unwrap().with_timezone(&Utc);
    let got = db::last_finished_scan_started_at(&pool).await.unwrap();
    assert_eq!(got, Some(expected), "network run must not move the resource-graph cutoff");
}
