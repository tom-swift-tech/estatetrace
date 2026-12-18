//! Regression tests for the 2026-12-18 review findings in the db crate (M4, M5, M6, L3, L4, L7a, L8).

use chrono::{DateTime, Utc};
use estatetrace_core::*;
use estatetrace_db as db;
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tracing::field::{Field, Visit};
use tracing::span::{Attributes, Record};
use tracing::{Event, Metadata, Subscriber};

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

fn pack_content() -> Value {
    json!({ "controls": [] })
}

async fn raw_pack_row(pool: &sqlx::SqlitePool, revision: &str, activated: i64, created: &str) {
    sqlx::query(
        "INSERT INTO policy_packs(id, name, revision, owner, activated, reviewed_by, content_json, created_at)
         VALUES('PACK-1', 'Pack', ?, NULL, ?, NULL, '{}', ?)",
    )
    .bind(revision)
    .bind(activated)
    .bind(created)
    .execute(pool)
    .await
    .unwrap();
}

async fn active_revisions(pool: &sqlx::SqlitePool) -> Vec<String> {
    let rows: Vec<(String,)> =
        sqlx::query_as("SELECT revision FROM policy_packs WHERE id = 'PACK-1' AND activated = 1 ORDER BY revision")
            .fetch_all(pool)
            .await
            .unwrap();
    rows.into_iter().map(|r| r.0).collect()
}

// L4: migration 008 keeps only the newest activated revision of a pack.
#[tokio::test]
async fn l4_migration_008_keeps_only_newest_active_revision() {
    let dir = tempfile::tempdir().unwrap();
    let pool = db::open_db(&dir.path().join("l4m.db")).await.unwrap();
    // Recreate the pre-008 state: no unique index, version 8 not recorded, two active rows.
    sqlx::query("DROP INDEX IF EXISTS ux_policy_packs_one_active").execute(&pool).await.unwrap();
    sqlx::query("DELETE FROM schema_migrations WHERE version = 8").execute(&pool).await.unwrap();
    raw_pack_row(&pool, "1", 1, "2026-12-01T00:00:00Z").await;
    raw_pack_row(&pool, "2", 1, "2026-12-02T00:00:00Z").await;

    db::migrate(&pool).await.unwrap();

    assert_eq!(active_revisions(&pool).await, vec!["2".to_string()]);
}

// L4: the database itself refuses a second active revision of one pack.
#[tokio::test]
async fn l4_db_rejects_second_active_revision() {
    let dir = tempfile::tempdir().unwrap();
    let pool = db::open_db(&dir.path().join("l4u.db")).await.unwrap();
    raw_pack_row(&pool, "1", 1, "2026-12-01T00:00:00Z").await;
    let second = sqlx::query(
        "INSERT INTO policy_packs(id, name, revision, owner, activated, reviewed_by, content_json, created_at)
         VALUES('PACK-1', 'Pack', '2', NULL, 1, NULL, '{}', '2026-12-02T00:00:00Z')",
    )
    .execute(&pool)
    .await;
    assert!(second.is_err(), "a second activated revision must violate the unique index");
}

// L4: saving revision 2 as active deactivates revision 1 in the same call.
#[tokio::test]
async fn l4_save_policy_pack_activation_deactivates_other_revisions() {
    let dir = tempfile::tempdir().unwrap();
    let pool = db::open_db(&dir.path().join("l4s.db")).await.unwrap();
    let content = pack_content();
    db::save_policy_pack(&pool, "PACK-1", "Pack", "1", None, Some("op"), true, &content).await.unwrap();
    db::save_policy_pack(&pool, "PACK-1", "Pack", "2", None, Some("op"), true, &content).await.unwrap();
    assert_eq!(active_revisions(&pool).await, vec!["2".to_string()]);

    // Saving inactive does not touch the active revision.
    db::save_policy_pack(&pool, "PACK-1", "Pack", "3", None, Some("op"), false, &content).await.unwrap();
    assert_eq!(active_revisions(&pool).await, vec!["2".to_string()]);
}

// L7a: a corrupt stored timestamp is logged with its row id; the fallbacks stay.
#[derive(Clone, Default)]
struct Capture(Arc<Mutex<Vec<String>>>);

struct Fields(String);

impl Visit for Fields {
    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        self.0.push_str(&format!("{}={:?} ", field.name(), value));
    }
    fn record_str(&mut self, field: &Field, value: &str) {
        self.0.push_str(&format!("{}={} ", field.name(), value));
    }
}

impl Subscriber for Capture {
    fn enabled(&self, _: &Metadata<'_>) -> bool {
        true
    }
    fn new_span(&self, _: &Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }
    fn record(&self, _: &tracing::span::Id, _: &Record<'_>) {}
    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
    fn event(&self, event: &Event<'_>) {
        let mut fields = Fields(String::new());
        event.record(&mut fields);
        self.0.lock().unwrap().push(fields.0);
    }
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
}

fn observation(id: &str, name: &str, subscription: &str) -> ResourceObservation {
    ResourceObservation {
        id: id.into(),
        provider: Provider::Azure,
        resource_id: ResourceId::new(format!(
            "/subscriptions/{subscription}/resourceGroups/rg/providers/Microsoft.Network/virtualNetworks/{name}"
        )),
        tenant_id: TenantId::new("t"),
        subscription_id: SubscriptionId::new(subscription),
        resource_type: "microsoft.network/virtualnetworks".into(),
        name: name.into(),
        location: Some("eastus2".into()),
        resource_group: Some("rg".into()),
        tags: json!({}),
        properties: json!({}),
        scan_id: "scan-1".into(),
        observation_time: Utc::now(),
        evidence_available: true,
        lifecycle_epoch: 1,
        arm_meta: json!({}),
    }
}

#[test]
fn l7a_corrupt_stored_timestamps_warn_with_row_id_and_keep_fallbacks() {
    let capture = Capture::default();
    let logs = capture.0.clone();
    tracing::subscriber::with_default(capture, || {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        rt.block_on(async {
            let dir = tempfile::tempdir().unwrap();
            let pool = db::open_db(&dir.path().join("l7a.db")).await.unwrap();

            db::insert_observation(&pool, &observation("obs-corrupt", "vnet-a", "s1")).await.unwrap();
            sqlx::query("UPDATE resource_observations SET observation_time = 'not-a-time' WHERE id = 'obs-corrupt'")
                .execute(&pool)
                .await
                .unwrap();
            let latest = db::list_latest_resources(&pool).await.unwrap();
            assert_eq!(latest.len(), 1);
            assert!(latest[0].observation_time > Utc::now() - chrono::Duration::minutes(5),
                "observation keeps its now() fallback");

            sqlx::query(
                "INSERT INTO finding_intervals(id, pack_id, pack_revision, clause_revision, resource_id,
                    subscription_id, control_id, outcome, severity, environment, detail, evidence_json,
                    opened_at, opened_scan_id, first_observation_id, last_evaluated_at, last_scan_id,
                    last_observation_id)
                 VALUES('fi-corrupt', 'PACK-1', '1', '1', 'res-f', 's1', 'C-1', 'fail', 'high', 'prod',
                    'd', '{}', 'not-a-time', 'scan-1', 'obs-1', 'also-bad', 'scan-1', 'obs-1')",
            )
            .execute(&pool)
            .await
            .unwrap();
            let findings = db::findings_for_resource(&pool, "res-f").await.unwrap();
            assert_eq!(findings.len(), 1);
            assert_eq!(findings[0].opened_at, DateTime::<Utc>::MIN_UTC, "finding keeps MIN_UTC fallback");
            assert_eq!(findings[0].last_evaluated_at, DateTime::<Utc>::MIN_UTC);
        });
    });
    let logged = logs.lock().unwrap().join("\n");
    assert!(logged.contains("obs-corrupt"), "warn must name the observation row: {logged}");
    assert!(logged.contains("fi-corrupt"), "warn must name the finding row: {logged}");
}
