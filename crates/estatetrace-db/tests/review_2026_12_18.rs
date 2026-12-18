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

// M5: clear_checkpoint drops only the named subscription's checkpoint.
#[tokio::test]
async fn m5_clear_checkpoint_clears_only_that_subscription() {
    let dir = tempfile::tempdir().unwrap();
    let pool = db::open_db(&dir.path().join("m5.db")).await.unwrap();
    db::upsert_coverage(&pool, "azure_resource_graph", "sub-a", Some("tok-a"), true, None).await.unwrap();
    db::upsert_coverage(&pool, "azure_resource_graph", "sub-b", Some("tok-b"), true, None).await.unwrap();

    db::clear_checkpoint(&pool, "azure_resource_graph", "sub-a").await.unwrap();

    assert_eq!(db::get_checkpoint(&pool, "azure_resource_graph", "sub-a").await.unwrap(), None);
    assert_eq!(
        db::get_checkpoint(&pool, "azure_resource_graph", "sub-b").await.unwrap(),
        Some("tok-b".to_string())
    );
    // Clearing a subscription with no coverage row is not an error.
    db::clear_checkpoint(&pool, "azure_resource_graph", "sub-none").await.unwrap();
}

fn net_result(resource_id: &str, subscription_id: &str) -> NetworkExposureResult {
    NetworkExposureResult {
        resource_id: resource_id.into(),
        subscription_id: subscription_id.into(),
        subscription_name: None,
        tenant_id: "t".into(),
        resource_type: "microsoft.storage/storageaccounts".into(),
        name: resource_id.into(),
        resource_group: None,
        location: None,
        verdict: NetworkAclVerdict::PublicDisabled,
        outcome: EvalOutcome::Pass,
        public_network_access: None,
        default_action: None,
        bypass: None,
        offending_entries: vec![],
        known_network_matches: vec![],
        microsoft_excluded: vec![],
        private_matches: vec![],
        notes: vec![],
        evaluated_at: Utc::now(),
    }
}

// M6: a network scan replaces findings only for the subscriptions it scanned.
#[tokio::test]
async fn m6_network_scan_replaces_only_scanned_subscriptions() {
    let dir = tempfile::tempdir().unwrap();
    let pool = db::open_db(&dir.path().join("m6.db")).await.unwrap();
    db::replace_network_exposure_findings_for(
        &pool,
        &["sub-x".to_string(), "sub-y".to_string()],
        &[net_result("res-x", "sub-x"), net_result("res-y", "sub-y")],
    )
    .await
    .unwrap();

    // A later scan covers only sub-y. The tenant-wide result for sub-x must survive.
    db::replace_network_exposure_findings_for(
        &pool,
        &["sub-y".to_string()],
        &[net_result("res-y2", "sub-y")],
    )
    .await
    .unwrap();
    let mut ids: Vec<String> = db::list_network_exposure_findings(&pool)
        .await
        .unwrap()
        .into_iter()
        .map(|r| r.resource_id)
        .collect();
    ids.sort();
    assert_eq!(ids, vec!["res-x".to_string(), "res-y2".to_string()]);

    // An empty scanned set deletes nothing.
    db::replace_network_exposure_findings_for(&pool, &[], &[]).await.unwrap();
    assert_eq!(db::list_network_exposure_findings(&pool).await.unwrap().len(), 2);
}

// L4: save_and_activate activates the revision and reports the revisions it displaced.
#[tokio::test]
async fn l4_save_and_activate_returns_previously_active_revisions() {
    let dir = tempfile::tempdir().unwrap();
    let pool = db::open_db(&dir.path().join("l4a.db")).await.unwrap();
    let content = pack_content();
    db::save_policy_pack(&pool, "PACK-1", "Pack", "1", None, Some("op"), true, &content).await.unwrap();

    let previous = db::save_and_activate_policy_pack(&pool, "PACK-1", "Pack", "2", None, Some("op"), &content)
        .await
        .unwrap();

    assert_eq!(previous, vec!["1".to_string()]);
    assert_eq!(active_revisions(&pool).await, vec!["2".to_string()]);
}

// L8: per-subscription latest resources, nothing from other subscriptions.
#[tokio::test]
async fn l8_latest_resources_for_subscription_is_scoped() {
    let dir = tempfile::tempdir().unwrap();
    let pool = db::open_db(&dir.path().join("l8.db")).await.unwrap();
    db::insert_observation(&pool, &observation("obs-a1", "vnet-a1", "sub-a")).await.unwrap();
    db::insert_observation(&pool, &observation("obs-b1", "vnet-b1", "sub-b")).await.unwrap();

    let rows = db::list_latest_resources_for_subscription(&pool, "sub-a").await.unwrap();
    let names: Vec<String> = rows.into_iter().map(|r| r.name).collect();
    assert_eq!(names, vec!["vnet-a1".to_string()]);
    assert!(db::list_latest_resources_for_subscription(&pool, "sub-none").await.unwrap().is_empty());
}

fn change(id: &str, subscription: &str, observed: DateTime<Utc>) -> ChangeEvent {
    ChangeEvent {
        id: id.into(),
        resource_id: ResourceId::new(format!("/subscriptions/{subscription}/resourceGroups/rg/providers/x/{id}")),
        subscription_id: SubscriptionId::new(subscription),
        source_event_id: None,
        label: ChangeLabel::Created,
        times: DualTime { event_time: None, observation_time: observed },
        before: None,
        after: None,
        property_diffs: json!({}),
    }
}

// L3: the subscription filter runs before LIMIT; an empty scope returns nothing.
#[tokio::test]
async fn l3_scoped_recent_changes_filter_before_limit() {
    let dir = tempfile::tempdir().unwrap();
    let pool = db::open_db(&dir.path().join("l3.db")).await.unwrap();
    let now = Utc::now();
    db::insert_change_event(&pool, &change("tracked-old", "tracked", now - chrono::Duration::days(1)))
        .await
        .unwrap();
    for i in 0..600 {
        db::insert_change_event(&pool, &change(&format!("untracked-{i}"), "untracked", now))
            .await
            .unwrap();
    }

    let scoped = db::list_recent_changes_scoped(&pool, &["tracked".to_string()], 1).await.unwrap();
    assert_eq!(scoped.len(), 1);
    assert_eq!(scoped[0].id, "tracked-old");

    assert!(db::list_recent_changes_scoped(&pool, &[], 10).await.unwrap().is_empty());

    // The unscoped reader is unchanged: newest first, untracked rows included.
    let all = db::list_recent_changes(&pool, 1).await.unwrap();
    assert!(all[0].id.starts_with("untracked-"));
}

async fn open_interval(pool: &sqlx::SqlitePool, id: &str, pack_revision: &str) {
    sqlx::query(
        "INSERT INTO finding_intervals(id, pack_id, pack_revision, clause_revision, resource_id,
            subscription_id, control_id, outcome, severity, environment, detail, evidence_json,
            opened_at, opened_scan_id, first_observation_id, last_evaluated_at, last_scan_id,
            last_observation_id)
         VALUES(?, 'PACK-1', ?, '1', 'res-1', 's1', 'C-1', 'fail', 'high', 'prod',
            'd', '{}', '2026-12-01T00:00:00Z', 'scan-1', 'obs-1', '2026-12-01T00:00:00Z', 'scan-1', 'obs-1')",
    )
    .bind(id)
    .bind(pack_revision)
    .execute(pool)
    .await
    .unwrap();
}

async fn interval_state(pool: &sqlx::SqlitePool, id: &str) -> (Option<String>, Option<String>) {
    sqlx::query_as("SELECT closed_at, close_reason FROM finding_intervals WHERE id = ?")
        .bind(id)
        .fetch_one(pool)
        .await
        .unwrap()
}

// Activating revision 2 closes the open findings of revision 1 in the same save: an active-revision
// change must close findings (AGENT.md; review follow-up to L4).
#[tokio::test]
async fn activating_new_revision_closes_open_findings_of_displaced_revision() {
    let dir = tempfile::tempdir().unwrap();
    let pool = db::open_db(&dir.path().join("close1.db")).await.unwrap();
    let content = pack_content();
    db::save_policy_pack(&pool, "PACK-1", "Pack", "1", None, Some("op"), true, &content).await.unwrap();
    open_interval(&pool, "fi-r1", "1").await;

    db::save_policy_pack(&pool, "PACK-1", "Pack", "2", None, Some("op"), true, &content).await.unwrap();

    let (closed_at, reason) = interval_state(&pool, "fi-r1").await;
    assert!(closed_at.is_some(), "revision 1's open interval must close");
    assert_eq!(reason.as_deref(), Some("pack_revision"));
    assert_eq!(active_revisions(&pool).await, vec!["2".to_string()]);

    // The later activate step is harmless: nothing is displaced now, so it closes 0.
    let before = db::set_pack_active_revision(&pool, "PACK-1", Some("2")).await.unwrap();
    assert_eq!(before, vec!["2".to_string()]);
    assert_eq!(db::close_findings_for_pack(&pool, "PACK-1", CloseReason::PackRevision).await.unwrap(), 0);
}

// Re-saving the already-active revision displaces nothing, so it closes nothing.
#[tokio::test]
async fn saving_the_active_revision_again_closes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let pool = db::open_db(&dir.path().join("close2.db")).await.unwrap();
    let content = pack_content();
    db::save_policy_pack(&pool, "PACK-1", "Pack", "1", None, Some("op"), true, &content).await.unwrap();
    open_interval(&pool, "fi-r1", "1").await;

    db::save_policy_pack(&pool, "PACK-1", "Pack", "1", None, Some("op"), true, &content).await.unwrap();

    let (closed_at, reason) = interval_state(&pool, "fi-r1").await;
    assert!(closed_at.is_none(), "open interval must stay open");
    assert_eq!(reason, None);
    assert_eq!(active_revisions(&pool).await, vec!["1".to_string()]);
}

// Re-importing the active revision without activation must not switch it off silently:
// deactivation goes through its own path, which closes the pack's findings.
#[tokio::test]
async fn saving_the_active_revision_unactivated_keeps_it_active() {
    let dir = tempfile::tempdir().unwrap();
    let pool = db::open_db(&dir.path().join("reimport.db")).await.unwrap();
    let content = pack_content();
    db::save_policy_pack(&pool, "PACK-1", "Pack", "1", None, Some("op"), true, &content).await.unwrap();
    open_interval(&pool, "fi-r1", "1").await;

    db::save_policy_pack(&pool, "PACK-1", "Pack", "1", None, Some("op"), false, &content).await.unwrap();

    assert_eq!(active_revisions(&pool).await, vec!["1".to_string()]);
    let (closed_at, _) = interval_state(&pool, "fi-r1").await;
    assert!(closed_at.is_none(), "open interval of the still-active revision must stay open");
}

// R8: the table is keyed by resource_id, so a subscription id that differs only by case must
// still replace the old row instead of colliding with it.
#[tokio::test]
async fn r8_network_replace_matches_subscription_case_insensitively() {
    let dir = tempfile::tempdir().unwrap();
    let pool = db::open_db(&dir.path().join("r8.db")).await.unwrap();
    db::replace_network_exposure_findings_for(
        &pool,
        &["SUB-ABC".to_string()],
        &[net_result("/subscriptions/SUB-ABC/res", "SUB-ABC")],
    )
    .await
    .unwrap();

    db::replace_network_exposure_findings_for(
        &pool,
        &["sub-abc".to_string()],
        &[net_result("/subscriptions/SUB-ABC/res", "sub-abc")],
    )
    .await
    .unwrap();

    let rows = db::list_network_exposure_findings(&pool).await.unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].subscription_id, "sub-abc");
}

async fn block_interval_updates(pool: &sqlx::SqlitePool) {
    sqlx::query(
        "CREATE TRIGGER block_close BEFORE UPDATE ON finding_intervals
         BEGIN SELECT RAISE(ABORT, 'injected close failure'); END",
    )
    .execute(pool)
    .await
    .unwrap();
}

// R9: activation and the closing of findings are one transaction; if closing fails, the
// previous revision stays active.
#[tokio::test]
async fn r9_activate_pack_revision_is_atomic_with_closing_findings() {
    let dir = tempfile::tempdir().unwrap();
    let pool = db::open_db(&dir.path().join("r9a.db")).await.unwrap();
    let content = pack_content();
    db::save_policy_pack(&pool, "PACK-1", "Pack", "1", None, Some("op"), true, &content).await.unwrap();
    db::save_policy_pack(&pool, "PACK-1", "Pack", "2", None, Some("op"), false, &content).await.unwrap();
    open_interval(&pool, "fi-r1", "1").await;
    block_interval_updates(&pool).await;

    assert!(db::activate_pack_revision(&pool, "PACK-1", "2").await.is_err());

    assert_eq!(active_revisions(&pool).await, vec!["1".to_string()]);
    assert!(interval_state(&pool, "fi-r1").await.0.is_none());
}

#[tokio::test]
async fn r9_activate_pack_revision_closes_findings_when_it_succeeds() {
    let dir = tempfile::tempdir().unwrap();
    let pool = db::open_db(&dir.path().join("r9b.db")).await.unwrap();
    let content = pack_content();
    db::save_policy_pack(&pool, "PACK-1", "Pack", "1", None, Some("op"), true, &content).await.unwrap();
    db::save_policy_pack(&pool, "PACK-1", "Pack", "2", None, Some("op"), false, &content).await.unwrap();
    open_interval(&pool, "fi-r1", "1").await;

    assert_eq!(db::activate_pack_revision(&pool, "PACK-1", "2").await.unwrap(), 1);

    assert_eq!(active_revisions(&pool).await, vec!["2".to_string()]);
    assert_eq!(interval_state(&pool, "fi-r1").await.1.as_deref(), Some("pack_revision"));
    // Re-activating the active revision closes nothing.
    assert_eq!(db::activate_pack_revision(&pool, "PACK-1", "2").await.unwrap(), 0);
}

#[tokio::test]
async fn r9_deactivate_is_atomic_with_closing_findings() {
    let dir = tempfile::tempdir().unwrap();
    let pool = db::open_db(&dir.path().join("r9c.db")).await.unwrap();
    let content = pack_content();
    db::save_policy_pack(&pool, "PACK-1", "Pack", "1", None, Some("op"), true, &content).await.unwrap();
    open_interval(&pool, "fi-r1", "1").await;
    block_interval_updates(&pool).await;

    assert!(db::deactivate_pack_revisions(&pool, "PACK-1").await.is_err());
    assert_eq!(active_revisions(&pool).await, vec!["1".to_string()]);

    sqlx::query("DROP TRIGGER block_close").execute(&pool).await.unwrap();
    assert_eq!(db::deactivate_pack_revisions(&pool, "PACK-1").await.unwrap(), 1);
    assert!(active_revisions(&pool).await.is_empty());
    assert_eq!(interval_state(&pool, "fi-r1").await.1.as_deref(), Some("pack_deactivated"));
}

// R2: the page-cap flag of the latest refresh is stored and served with the cached queues.
#[tokio::test]
async fn r2_queue_truncated_flag_is_persisted() {
    let dir = tempfile::tempdir().unwrap();
    let pool = db::open_db(&dir.path().join("r2.db")).await.unwrap();
    assert!(!db::queues_truncated(&pool).await.unwrap());
    db::set_queue_meta(&pool, "executed", None, false, false, None).await.unwrap();

    db::set_queues_truncated(&pool, true).await.unwrap();
    assert!(db::queues_truncated(&pool).await.unwrap());
    let meta = db::get_queue_meta(&pool).await.unwrap();
    assert_eq!(meta[0]["truncated"], true);

    db::set_queues_truncated(&pool, false).await.unwrap();
    assert!(!db::queues_truncated(&pool).await.unwrap());
}
