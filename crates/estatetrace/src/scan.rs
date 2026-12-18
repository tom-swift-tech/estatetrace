use crate::state::AppState;
use anyhow::Result;
use chrono::Duration;
use estatetrace_azure::{diff_observations, Collector};
use estatetrace_core::{
    classify, ChangeLabel, ClassifyInput, DecisionKind, ResourceId, ResourceObservation,
    subscription_access_gap, SubscriptionId,
};
use estatetrace_db as db;
use estatetrace_policy::{
    builtin_resource_kinds, evaluate_pack, in_tracked_subscriptions, parse_pack_json, JoinIndex,
    PolicyPack,
};
use std::collections::HashSet;
use tracing::{info, warn};

pub async fn run_scan(state: &AppState) -> Result<()> {
    run_scan_for(state, None).await
}

pub async fn run_scan_for(state: &AppState, subscription_ids: Option<&[String]>) -> Result<()> {
    let _guard = state.scan_lock.lock().await;
    let scan_id = db::create_scan_run(&state.pool, "azure_resource_graph").await?;
    info!("starting scan {scan_id}");

    // M10: every error exit after the run row exists finishes the run as failed, so no run is
    // left `running` after an error.
    match run_scan_body(state, &scan_id, subscription_ids).await {
        Ok(()) => Ok(()),
        Err(e) => {
            if let Err(fe) =
                db::finish_scan_run(&state.pool, &scan_id, "failed", Some(&e.to_string())).await
            {
                warn!("could not mark scan {scan_id} failed: {fe}");
            }
            Err(e)
        }
    }
}

/// What the per-subscription passes of one scan accumulate for the evaluation step.
#[derive(Default)]
struct ScanAccumulator {
    any_error: bool,
    all_obs: Vec<ResourceObservation>,
    /// Subscriptions whose inventory completed in a pass that started from the beginning.
    /// Only these may close finding intervals by absence (spec invariant 8, AC-P3-4/5).
    complete_subscriptions: HashSet<SubscriptionId>,
}

async fn run_scan_body(
    state: &AppState,
    scan_id: &str,
    subscription_ids: Option<&[String]>,
) -> Result<()> {
    let scope = db::resolve_effective_scope(&state.pool).await?;
    // Joins follow the whole tracked scope. A scan limited to some subscriptions still
    // needs VNets that live in the other tracked subscriptions (AC-P5-2 excludes only
    // subscriptions the operator left untracked).
    let tracked_ids: Vec<String> = scope
        .iter()
        .filter(|r| r.decision == DecisionKind::Track)
        .map(|r| r.subscription.id.as_str().to_string())
        .collect();
    let tracked: Vec<_> = scope
        .into_iter()
        .filter(|r| r.decision == DecisionKind::Track)
        .filter(|r| {
            subscription_ids
                .map(|ids| ids.iter().any(|id| id == r.subscription.id.as_str()))
                .unwrap_or(true)
        })
        .collect();

    if tracked.is_empty() {
        db::finish_scan_run(
            &state.pool,
            scan_id,
            "empty_scope",
            Some("no tracked subscriptions"),
        )
        .await?;
        return Ok(());
    }

    let collector = Collector::new();
    let mut acc = ScanAccumulator::default();
    // A DB error inside one subscription must not abort the scan or skip the later
    // subscriptions (M10, spec §7): it is recorded here and the run finishes `failed`.
    let mut db_errors: Vec<String> = Vec::new();

    for row in &tracked {
        if let Err(e) = scan_tracked_subscription(state, &collector, row, scan_id, &mut acc).await {
            warn!("scan of {} aborted by a database error: {e}", row.subscription.id);
            db_errors.push(format!("{}: {e}", row.subscription.id));
        }
    }

    // A failed pack write rolls back that pack only; the scan is then partial (spec §7).
    let eval_error = match evaluate_active_packs(
        state,
        scan_id,
        &acc.all_obs,
        &acc.complete_subscriptions,
        &tracked_ids,
    )
    .await
    {
        Ok(()) => None,
        Err(e) => {
            warn!("evaluation failed: {e}");
            Some(format!("evaluation failed: {e}"))
        }
    };

    let completeness = if !db_errors.is_empty() {
        "failed"
    } else if acc.any_error || eval_error.is_some() {
        "partial"
    } else {
        "complete"
    };
    let mut errors = db_errors;
    errors.extend(eval_error);
    let error_text = (!errors.is_empty()).then(|| errors.join("; "));
    db::finish_scan_run(&state.pool, scan_id, completeness, error_text.as_deref()).await?;
    info!("scan {scan_id} finished");
    Ok(())
}

/// One tracked subscription's collection: inventory, resource-group tags and change records.
/// A collector failure is recorded as a coverage gap and sets `acc.any_error`; only a DB error
/// is returned, and the caller isolates it to this subscription.
async fn scan_tracked_subscription(
    state: &AppState,
    collector: &Collector,
    row: &estatetrace_core::EffectiveScopeRow,
    scan_id: &str,
    acc: &mut ScanAccumulator,
) -> Result<()> {
    let sub = &row.subscription;

    // L5b: provider access is checked first but never untracks (AGENT.md scope order, spec §8
    // item 8). The gate lives here, in the scan, because `resolve_effective_scope` is shared by
    // inventory, compliance and export and must keep a blipping subscription tracked. The
    // subscription is not collected, is not added to `complete_subscriptions` (so no interval is
    // closed) and emits no deletes; it stays in `tracked_ids`, so joins still see its VNets.
    if let Some(reason) = subscription_access_gap(sub) {
        warn!("skipping {}: provider access issue: {reason}", sub.id);
        db::upsert_coverage(
            &state.pool,
            "azure_resource_graph",
            sub.id.as_str(),
            None,
            false,
            Some(&format!("provider access issue: {reason}")),
        )
        .await?;
        acc.any_error = true;
        return Ok(());
    }

    // L8: only this subscription's resources, not every subscription's.
    let previous = db::list_latest_resources_for_subscription(&state.pool, sub.id.as_str()).await?;

    let start_checkpoint =
        db::get_checkpoint(&state.pool, "azure_resource_graph", sub.id.as_str()).await?;
    let started_from_beginning = start_checkpoint.is_none();

    match scan_subscription_paged(
        state,
        collector,
        sub.tenant_id.as_str(),
        sub.id.as_str(),
        scan_id,
        &previous,
        start_checkpoint,
        started_from_beginning,
    )
    .await
    {
        Ok(pass) => {
            if pass.complete_from_beginning {
                acc.complete_subscriptions.insert(sub.id.clone());
            }
            acc.all_obs.extend(pass.resources);
            // P4: refresh resource-group tags (environment fallback + ownership).
            // Best effort: a failure here never fails the inventory pass.
            match collector.collect_resource_group_tags(sub.id.as_str()).await {
                Ok(rg_tags) => {
                    if let Err(e) = db::upsert_resource_group_tags(&state.pool, &rg_tags).await {
                        warn!("resource group tag upsert failed for {}: {e}", sub.id);
                    }
                }
                Err(e) => warn!("resource group tag query failed for {}: {e}", sub.id),
            }
        }
        Err(e) => {
            warn!("scan failed for {}: {e}", sub.id);
            db::upsert_coverage(
                &state.pool,
                "azure_resource_graph",
                sub.id.as_str(),
                None,
                false,
                Some(&e.to_string()),
            )
            .await?;
            if !started_from_beginning {
                // M5: a resumed pass that failed (for example an expired skip token) must not
                // be resumed again, or the subscription is wedged and never closes intervals.
                // A fresh pass that failed keeps the checkpoint its committed batches wrote.
                db::clear_checkpoint(&state.pool, "azure_resource_graph", sub.id.as_str()).await?;
            }
            acc.any_error = true;
        }
    }

    // Collect Azure Change Analysis records with an overlapping 1h window from last success (AZ-02).
    let change_since = db::get_last_success(&state.pool, "azure_changes", sub.id.as_str())
        .await
        .unwrap_or(None)
        .map(|t| (t - Duration::hours(1)).to_rfc3339());
    match collector
        .collect_changes(sub.id.as_str(), change_since.as_deref())
        .await
    {
        Ok(provider_changes) => {
            for ch in &provider_changes {
                let _ = db::insert_change_event(&state.pool, ch).await?;
            }
            db::upsert_coverage(
                &state.pool,
                "azure_changes",
                sub.id.as_str(),
                None,
                true,
                None,
            )
            .await?;
        }
        Err(e) => {
            warn!("change collection failed for {}: {e}", sub.id);
            db::upsert_coverage(
                &state.pool,
                "azure_changes",
                sub.id.as_str(),
                None,
                false,
                Some(&e.to_string()),
            )
            .await?;
            acc.any_error = true;
        }
    }
    Ok(())
}

/// Result of one subscription's inventory pass.
struct SubscriptionPass {
    resources: Vec<ResourceObservation>,
    /// The page sequence completed and started from the beginning (no resume checkpoint),
    /// so absence from `resources` means absence from the subscription.
    complete_from_beginning: bool,
}

/// Page Resource Graph, commit each batch, resume from checkpoint.
/// `mark_missing` only when the inventory completes AND the pass started from the beginning.
// The pass threads the scan context through as separate parameters; kept as-is to avoid a refactor.
#[allow(clippy::too_many_arguments)]
async fn scan_subscription_paged(
    state: &AppState,
    collector: &Collector,
    tenant_id: &str,
    subscription_id: &str,
    scan_id: &str,
    previous: &[ResourceObservation],
    start_checkpoint: Option<String>,
    started_from_beginning: bool,
) -> Result<SubscriptionPass> {
    let mut checkpoint = start_checkpoint;
    let mut seen: HashSet<ResourceId> = HashSet::new();
    let mut all_new: Vec<ResourceObservation> = Vec::new();

    loop {
        let batch = collector
            .collect_subscription_inventory(
                tenant_id,
                subscription_id,
                scan_id,
                checkpoint.as_deref(),
            )
            .await?;

        for obs in &batch.resources {
            db::insert_observation(&state.pool, obs).await?;
            seen.insert(obs.resource_id.clone());
        }
        all_new.extend(batch.resources);

        if batch.complete {
            // P5.1 drop guard: a complete pass that suddenly returns far fewer resources (lost
            // access, throttled partial answer, wrong context) must not infer deletions.
            let guards = state.settings.read().await.scan_guards.clone();
            let missing = previous
                .iter()
                .filter(|p| !seen.contains(&p.resource_id))
                .count();
            let drop = guards.check_drop(previous.len(), missing);
            let infer_deletions = started_from_beginning && drop.deletions_allowed;
            let note = if started_from_beginning && !drop.deletions_allowed {
                let n = guards.note(previous.len(), seen.len(), &drop);
                warn!("{subscription_id}: {n}");
                Some(n)
            } else {
                None
            };

            // Full inventory page sequence finished — clear checkpoint.
            db::upsert_coverage(
                &state.pool,
                "azure_resource_graph",
                subscription_id,
                None,
                true,
                note.as_deref(),
            )
            .await?;

            // Never mark_missing unless this pass covered the estate from the start
            // and passed the drop guard.
            if infer_deletions {
                for prev in previous {
                    if !seen.contains(&prev.resource_id) {
                        db::mark_missing(
                            &state.pool,
                            prev.resource_id.as_str(),
                            prev.observation_time,
                        )
                        .await?;
                    }
                }
            }

            let changes = if infer_deletions {
                diff_observations(previous, &all_new, scan_id)
            } else {
                // Resumed tail, or a guarded drop: emit create/update for seen resources,
                // never missing.
                let prev_seen: Vec<_> = previous
                    .iter()
                    .filter(|p| seen.contains(&p.resource_id))
                    .cloned()
                    .collect();
                diff_observations(&prev_seen, &all_new, scan_id)
                    .into_iter()
                    .filter(|e| e.label != ChangeLabel::MissingFromScan)
                    .collect()
            };

            for ch in &changes {
                let _ = db::insert_change_event(&state.pool, ch).await?;
            }

            return Ok(SubscriptionPass {
                resources: all_new,
                // A guarded drop must not close finding intervals by absence either.
                complete_from_beginning: infer_deletions,
            });
        }

        // Incomplete page — persist checkpoint after batch commit; do not mark_missing.
        checkpoint = batch.checkpoint.clone();
        db::upsert_coverage(
            &state.pool,
            "azure_resource_graph",
            subscription_id,
            checkpoint.as_deref(),
            false,
            Some("incomplete page batch"),
        )
        .await?;

        if checkpoint.is_none() {
            // Defensive: no skip token but incomplete flag — stop without mark_missing.
            break;
        }
    }

    Ok(SubscriptionPass {
        resources: all_new,
        complete_from_beginning: false,
    })
}

/// Evaluate every active pack (spec §3.1 `evaluate_pack`): kind-targeted controls, environment
/// applicability from the classification rules, and coverage gaps for controls that cannot be
/// judged per resource. Results are recorded as finding intervals, one transaction per pack
/// (spec §3.3 `record_pack_evaluation`). Every pack is attempted; the error lists the packs
/// whose write failed and rolled back.
async fn evaluate_active_packs(
    state: &AppState,
    scan_id: &str,
    resources: &[ResourceObservation],
    complete_subscriptions: &HashSet<SubscriptionId>,
    tracked_subscription_ids: &[String],
) -> Result<()> {
    let packs = db::active_policy_packs(&state.pool).await?;
    let rules = db::list_classification_rules(&state.pool).await?;
    // Full classification (subscription-name and resource-group-tag rules), not the
    // resource-only wrapper, so evaluation environments match what the inbox shows.
    let sub_names: std::collections::HashMap<String, String> = db::list_subscriptions(&state.pool)
        .await?
        .into_iter()
        .map(|s| (s.id.as_str().to_ascii_lowercase(), s.name))
        .collect();
    let rg_tags: std::collections::HashMap<(String, String), serde_json::Value> =
        db::get_resource_group_tags(&state.pool, None)
            .await?
            .into_iter()
            .map(|r| {
                (
                    (
                        r.subscription_id.as_str().to_ascii_lowercase(),
                        r.resource_group.to_ascii_lowercase(),
                    ),
                    r.tags,
                )
            })
            .collect();
    let env_of = |obs: &ResourceObservation| {
        let sub = obs.subscription_id.as_str().to_ascii_lowercase();
        let rg = obs.resource_group.as_deref().map(|g| g.to_ascii_lowercase());
        let input = ClassifyInput {
            obs,
            subscription_name: sub_names.get(&sub).map(String::as_str),
            rg_tags: rg.and_then(|g| rg_tags.get(&(sub.clone(), g))),
        };
        classify(&input, &rules).environment
    };
    let kinds = builtin_resource_kinds();
    // Joins use resources still present in a tracked subscription. A missing VNet, or a
    // VNet in a subscription the operator excluded, must not supply subnets (AC-P5-2).
    let present = db::list_present_resources(&state.pool).await?;
    let visible = in_tracked_subscriptions(&present, tracked_subscription_ids);
    let joins = JoinIndex::build(&visible);
    let mut failures: Vec<String> = Vec::new();
    for p in packs {
        let content = p.get("content").cloned().unwrap_or_default();
        let pack_id = p
            .get("id")
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_string();
        let revision = p
            .get("revision")
            .and_then(|v| v.as_str())
            .unwrap_or("1")
            .to_string();
        let mut pack = match parse_stored_pack(&content) {
            Ok(pack) => pack,
            Err(e) => {
                let label = if pack_id.is_empty() {
                    format!("revision {revision}")
                } else {
                    pack_id
                };
                failures.push(format!("pack {label}: {e}"));
                continue;
            }
        };
        // The stored row's revision is authoritative for AC-03.
        pack.revision = revision.clone();
        let result = evaluate_pack(&pack, resources, &env_of, kinds, &joins);
        let pack_id = if pack_id.is_empty() { pack.id.clone() } else { pack_id };
        match db::record_pack_evaluation(
            &state.pool,
            scan_id,
            &pack_id,
            &revision,
            complete_subscriptions,
            &result,
        )
        .await
        {
            Ok(stats) => info!(
                "pack {pack_id} rev {revision}: {} opened, {} continued, {} closed",
                stats.opened, stats.continued, stats.closed
            ),
            Err(e) => failures.push(format!("pack {pack_id}: {e}")),
        }
    }
    if failures.is_empty() {
        Ok(())
    } else {
        anyhow::bail!(failures.join("; "))
    }
}

fn parse_stored_pack(content: &serde_json::Value) -> Result<PolicyPack> {
    if content.is_object() {
        Ok(serde_json::from_value(content.clone())?)
    } else {
        parse_pack_json(&content.to_string())
    }
}

#[cfg(test)]
mod pack_eval_tests {
    use super::*;
    use crate::state::AppState;

    #[tokio::test]
    async fn a_bad_pack_does_not_skip_later_packs() {
        let dir = tempfile::tempdir().expect("tempdir");
        let state = AppState::bootstrap_in(dir.path().to_path_buf())
            .await
            .expect("bootstrap");
        let good = estatetrace_policy::pilot_pack();
        db::save_policy_pack(
            &state.pool,
            &good.id,
            &good.name,
            &good.revision,
            None,
            None,
            true,
            &serde_json::to_value(&good).unwrap(),
        )
        .await
        .unwrap();
        db::save_policy_pack(
            &state.pool,
            "bad-pack",
            "Bad",
            "1",
            None,
            None,
            true,
            &serde_json::json!({ "schema_version": 1 }),
        )
        .await
        .unwrap();
        let err = evaluate_active_packs(&state, "scan-1", &[], &HashSet::new(), &[])
            .await
            .expect_err("the unreadable pack fails the scan");
        let msg = err.to_string();
        assert!(msg.contains("bad-pack"), "{msg}");
        assert!(
            !msg.contains(&good.id),
            "readable pack should be recorded, not listed as a failure: {msg}"
        );
    }
}

#[cfg(test)]
mod scan_run_tests {
    use super::*;
    use crate::state::AppState;
    use estatetrace_core::{SubscriptionInfo, TenantDefault, TenantId, TenantInfo};

    // These tests run the real scan loop against a tracked subscription. Collection shells out to
    // `az`, which is absent or unauthenticated for these fake subscription ids, so every
    // collection call fails: that is the failure path under test.

    async fn state_with_subs(subs: &[(&str, Option<&str>)]) -> (tempfile::TempDir, AppState) {
        let dir = tempfile::tempdir().expect("tempdir");
        let state = AppState::bootstrap_in(dir.path().to_path_buf())
            .await
            .expect("bootstrap");
        db::upsert_tenant(
            &state.pool,
            &TenantInfo {
                id: TenantId::new("t-1"),
                name: "Tenant".into(),
                needs_sign_in: false,
                last_refresh: None,
                access_issue: None,
            },
        )
        .await
        .unwrap();
        db::set_tenant_default(
            &state.pool,
            &TenantDefault {
                tenant_id: TenantId::new("t-1"),
                auto_track_new: true,
            },
        )
        .await
        .unwrap();
        for (id, access_issue) in subs {
            db::upsert_subscription(
                &state.pool,
                &SubscriptionInfo {
                    id: SubscriptionId::new(*id),
                    tenant_id: TenantId::new("t-1"),
                    name: format!("name-{id}"),
                    state: "Enabled".into(),
                    quota_id: None,
                    tags: serde_json::json!({}),
                    access_issue: access_issue.map(|s| s.to_string()),
                    last_refresh: None,
                    metadata_read: true,
                },
            )
            .await
            .unwrap();
        }
        (dir, state)
    }

    async fn run_row(state: &AppState) -> (Option<String>, String, Option<String>) {
        sqlx::query_as(
            "SELECT finished_at, completeness, error FROM scan_runs WHERE source = 'azure_resource_graph'",
        )
        .fetch_one(&state.pool)
        .await
        .unwrap()
    }

    // AC-M5: a resumed pass that fails clears the checkpoint.
    #[tokio::test]
    async fn m5_failed_resumed_pass_clears_the_checkpoint() {
        let (_dir, state) = state_with_subs(&[("sub-a", None)]).await;
        db::upsert_coverage(&state.pool, "azure_resource_graph", "sub-a", Some("stale-token"), false, None)
            .await
            .unwrap();
        sqlx::query("UPDATE source_coverage SET last_checkpoint = 'stale-token' WHERE subscription_id = 'sub-a'")
            .execute(&state.pool)
            .await
            .unwrap();
        assert_eq!(
            db::get_checkpoint(&state.pool, "azure_resource_graph", "sub-a").await.unwrap(),
            Some("stale-token".to_string())
        );

        run_scan_for(&state, None).await.unwrap();

        assert_eq!(
            db::get_checkpoint(&state.pool, "azure_resource_graph", "sub-a").await.unwrap(),
            None
        );
    }

    // AC-M10: a DB error in one subscription finishes the run as failed and the next
    // subscription is still attempted.
    #[tokio::test]
    async fn m10_db_error_mid_subscription_finishes_run_failed_and_continues() {
        let (_dir, state) = state_with_subs(&[("sub-a", None), ("sub-b", None)]).await;
        sqlx::query(
            "CREATE TRIGGER boom BEFORE INSERT ON source_coverage
             WHEN NEW.subscription_id = 'sub-a' AND NEW.source = 'azure_resource_graph'
             BEGIN SELECT RAISE(ABORT, 'injected failure'); END",
        )
        .execute(&state.pool)
        .await
        .unwrap();

        let _ = run_scan_for(&state, None).await;

        let (finished_at, completeness, error) = run_row(&state).await;
        assert!(finished_at.is_some(), "run must be finished, not left running");
        assert_eq!(completeness, "failed");
        assert!(error.unwrap_or_default().contains("injected failure"));
        let b_rows: (i64,) = sqlx::query_as(
            "SELECT COUNT(*) FROM source_coverage WHERE source = 'azure_resource_graph' AND subscription_id = 'sub-b'",
        )
        .fetch_one(&state.pool)
        .await
        .unwrap();
        assert_eq!(b_rows.0, 1, "sub-b must still be attempted after sub-a's DB error");
    }

    // AC-M10: an error before the loop (scope resolution) also finishes the run.
    #[tokio::test]
    async fn m10_error_before_the_loop_finishes_run_failed() {
        let (_dir, state) = state_with_subs(&[("sub-a", None)]).await;
        sqlx::query("ALTER TABLE subscriptions RENAME TO subscriptions_gone")
            .execute(&state.pool)
            .await
            .unwrap();

        assert!(run_scan_for(&state, None).await.is_err());

        let (finished_at, completeness, _) = run_row(&state).await;
        assert!(finished_at.is_some(), "run must be finished, not left running");
        assert_eq!(completeness, "failed");
    }

    // AC-L5: a tracked subscription with an access issue is skipped with a labelled coverage
    // gap, and its open findings stay open.
    #[tokio::test]
    async fn l5b_access_gap_subscription_is_skipped_with_label_and_keeps_findings_open() {
        let (_dir, state) =
            state_with_subs(&[("sub-a", Some("AuthorizationFailed"))]).await;
        sqlx::query(
            "INSERT INTO finding_intervals(id, pack_id, pack_revision, clause_revision, resource_id,
                subscription_id, control_id, outcome, severity, environment, detail, evidence_json,
                opened_at, opened_scan_id, first_observation_id, last_evaluated_at, last_scan_id,
                last_observation_id)
             VALUES('fi-1', 'PACK-1', '1', '1', 'res-1', 'sub-a', 'C-1', 'fail', 'high', 'prod',
                'd', '{}', '2026-12-01T00:00:00Z', 'scan-1', 'obs-1', '2026-12-01T00:00:00Z', 'scan-1', 'obs-1')",
        )
        .execute(&state.pool)
        .await
        .unwrap();

        run_scan_for(&state, None).await.unwrap();

        let closed: (Option<String>,) =
            sqlx::query_as("SELECT closed_at FROM finding_intervals WHERE id = 'fi-1'")
                .fetch_one(&state.pool)
                .await
                .unwrap();
        assert_eq!(closed.0, None, "an access gap must not close intervals");
        let gap: (Option<String>, Option<String>) = sqlx::query_as(
            "SELECT gap_start, notes FROM source_coverage
             WHERE source = 'azure_resource_graph' AND subscription_id = 'sub-a'",
        )
        .fetch_one(&state.pool)
        .await
        .unwrap();
        assert!(gap.0.is_some(), "the gap must be recorded");
        assert!(
            gap.1.unwrap_or_default().contains("AuthorizationFailed"),
            "the gap must carry the access issue as its label"
        );
        // Collection was skipped entirely, so no other source was attempted for it.
        let changes: (i64,) = sqlx::query_as(
            "SELECT COUNT(*) FROM source_coverage WHERE source = 'azure_changes' AND subscription_id = 'sub-a'",
        )
        .fetch_one(&state.pool)
        .await
        .unwrap();
        assert_eq!(changes.0, 0);
        // The subscription is still tracked.
        assert_eq!(db::tracked_subscription_ids(&state.pool).await.unwrap(), vec!["sub-a".to_string()]);
    }

    // AC-L8: the per-subscription loop loads one subscription's resources, not every
    // subscription's. The needle is split so this test does not match itself.
    #[test]
    fn l8_scan_loop_does_not_load_every_subscriptions_resources() {
        let source = include_str!("scan.rs");
        let needle = concat!("db::list_latest_", "resources(");
        assert_eq!(source.matches(needle).count(), 0);
    }
}
