use crate::state::AppState;
use anyhow::Result;
use chrono::Duration;
use estatetrace_azure::{diff_observations, Collector};
use estatetrace_core::{ChangeLabel, DecisionKind, ResourceObservation};
use estatetrace_db as db;
use estatetrace_policy::{evaluate_pack_on_resources_with_rules, parse_pack_json, PolicyPack};
use tracing::{info, warn};

pub async fn run_scan(state: &AppState) -> Result<()> {
    let _guard = state.scan_lock.lock().await;
    let scan_id = db::create_scan_run(&state.pool, "azure_resource_graph").await?;
    info!("starting scan {scan_id}");

    let scope = db::resolve_effective_scope(&state.pool).await?;
    let tracked: Vec<_> = scope
        .into_iter()
        .filter(|r| r.decision == DecisionKind::Track)
        .collect();

    if tracked.is_empty() {
        db::finish_scan_run(
            &state.pool,
            &scan_id,
            "empty_scope",
            Some("no tracked subscriptions"),
        )
        .await?;
        return Ok(());
    }

    let collector = Collector::new();
    let mut any_error = false;
    let mut all_obs: Vec<ResourceObservation> = Vec::new();

    for row in &tracked {
        let sub = &row.subscription;
        let previous: Vec<ResourceObservation> = db::list_latest_resources(&state.pool)
            .await?
            .into_iter()
            .filter(|o| o.subscription_id == sub.id)
            .collect();

        // Page inventory in stable resource-ID order; resume from checkpoint if interrupted,
        // committing each batch before advancing checkpoint (AZ-02).
        let mut collected: Vec<ResourceObservation> = Vec::new();
        let mut skip_token: Option<String> =
            db::get_checkpoint(&state.pool, "azure_resource_graph", sub.id.as_str())
                .await
                .unwrap_or(None);
        let resumed_from_checkpoint = skip_token.is_some();
        let mut full_pass_complete = false;
        let mut sub_failed = false;

        loop {
            match collector
                .collect_subscription_inventory(
                    sub.tenant_id.as_str(),
                    sub.id.as_str(),
                    &scan_id,
                    skip_token.as_deref(),
                )
                .await
            {
                Ok(batch) => {
                    for obs in &batch.resources {
                        db::insert_observation(&state.pool, obs).await?;
                    }
                    collected.extend(batch.resources);
                    skip_token = batch.checkpoint.clone();
                    if batch.complete || skip_token.is_none() {
                        full_pass_complete = true;
                        db::upsert_coverage(
                            &state.pool,
                            "azure_resource_graph",
                            sub.id.as_str(),
                            None,
                            true,
                            None,
                        )
                        .await?;
                        break;
                    }
                    // Persist checkpoint after committing this batch.
                    db::upsert_coverage(
                        &state.pool,
                        "azure_resource_graph",
                        sub.id.as_str(),
                        skip_token.as_deref(),
                        false,
                        Some("paging in progress"),
                    )
                    .await?;
                }
                Err(e) => {
                    warn!("scan failed for {}: {e}", sub.id);
                    db::upsert_coverage(
                        &state.pool,
                        "azure_resource_graph",
                        sub.id.as_str(),
                        skip_token.as_deref(),
                        false,
                        Some(&e.to_string()),
                    )
                    .await?;
                    any_error = true;
                    sub_failed = true;
                    break;
                }
            }
        }

        // Only emit MissingFromScan when a complete, non-resumed inventory pass succeeded (AZ-02).
        if full_pass_complete && !sub_failed {
            let changes = diff_observations(&previous, &collected, &scan_id);
            for ch in &changes {
                if resumed_from_checkpoint && ch.label == ChangeLabel::MissingFromScan {
                    continue;
                }
                let _ = db::insert_change_event(&state.pool, ch).await?;
            }
            if !resumed_from_checkpoint {
                for prev in &previous {
                    if !collected.iter().any(|r| r.resource_id == prev.resource_id) {
                        // Preserve the resource's actual last_seen observation_time (not Utc::now()).
                        db::mark_missing(
                            &state.pool,
                            prev.resource_id.as_str(),
                            prev.observation_time,
                        )
                        .await?;
                    }
                }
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
                any_error = true;
            }
        }

        all_obs.extend(collected);
    }

    // Evaluate active packs
    if let Err(e) = evaluate_active_packs(state, &all_obs).await {
        warn!("evaluation failed: {e}");
    }

    db::finish_scan_run(
        &state.pool,
        &scan_id,
        if any_error { "partial" } else { "complete" },
        None,
    )
    .await?;
    info!("scan {scan_id} finished");
    Ok(())
}

async fn evaluate_active_packs(state: &AppState, resources: &[ResourceObservation]) -> Result<()> {
    let packs = db::active_policy_packs(&state.pool).await?;
    let rules = db::list_classification_rules(&state.pool)
        .await
        .unwrap_or_default();
    for p in packs {
        let content = p.get("content").cloned().unwrap_or_default();
        let revision = p
            .get("revision")
            .and_then(|v| v.as_str())
            .unwrap_or("1")
            .to_string();
        let pack: PolicyPack = if content.is_object() {
            serde_json::from_value(content)?
        } else {
            parse_pack_json(&content.to_string())?
        };
        let evals = evaluate_pack_on_resources_with_rules(&pack.controls, &revision, resources, &rules);
        for ev in evals {
            db::insert_evaluation(&state.pool, &ev).await?;
        }
    }
    Ok(())
}