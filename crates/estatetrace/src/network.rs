use crate::state::AppState;
use anyhow::Result;
use chrono::Utc;
use estatetrace_azure::{
    discover_tenants_and_subscriptions, Collector, NETWORK_EXPOSABLE_TYPES,
};
use estatetrace_core::{
    evaluate_resource_network_acl, is_dev_or_payg_subscription, Evaluation, NetworkExposureResult,
    ResourceId, ServiceTagCatalog, ServiceTagIndex, Severity,
};
use estatetrace_db as db;
use serde::Serialize;
use serde_json::json;
use std::path::Path;
use tracing::{info, warn};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize)]
pub struct NetworkScanSummary {
    pub scan_id: String,
    pub subscriptions_scanned: usize,
    pub subscriptions_excluded_dev_payg: usize,
    pub resources_scanned: usize,
    pub failing: usize,
    pub passing: usize,
    pub unknown: usize,
}

pub fn load_service_tags(profile: &Path) -> ServiceTagCatalog {
    let path = profile.join("service_tags.json");
    if !path.exists() {
        return ServiceTagCatalog::default();
    }
    std::fs::read_to_string(&path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

pub fn save_service_tags(profile: &Path, catalog: &ServiceTagCatalog) -> Result<()> {
    let path = profile.join("service_tags.json");
    std::fs::write(&path, serde_json::to_string_pretty(catalog)?)?;
    Ok(())
}

/// Scan the Azure tenant (all accessible subscriptions, or tracked-only) for publicly exposable
/// resources, enrich child firewall/networkRuleSet ACLs, and evaluate against Known Networks + Microsoft IPs.
/// By default (`include_dev_and_payg = false`), Visual Studio, Developer/DevTest, and Pay-As-You-Go
/// subscriptions are excluded unless explicitly turned on.
pub async fn run_network_exposure_scan(
    state: &AppState,
    all_accessible_in_tenant: bool,
    include_dev_and_payg: bool,
) -> Result<NetworkScanSummary> {
    let _guard = state.scan_lock.lock().await;
    let scan_id = db::create_scan_run(&state.pool, "azure_network_exposure").await?;
    info!(
        "starting network exposure scan {scan_id} (all_tenant={all_accessible_in_tenant}, include_dev_and_payg={include_dev_and_payg})"
    );

    let mut excluded_dev_payg = 0usize;
    let sub_ids: Vec<String> = if all_accessible_in_tenant {
        // Refresh discovery so newly added subscriptions in the tenant are included.
        if let Ok((tenants, subs)) = discover_tenants_and_subscriptions().await {
            for t in &tenants {
                let _ = db::upsert_tenant(&state.pool, t).await;
            }
            for s in &subs {
                let _ = db::upsert_subscription(&state.pool, s).await;
            }
        }
        let all_enabled: Vec<_> = db::list_subscriptions(&state.pool)
            .await?
            .into_iter()
            .filter(|s| s.state.eq_ignore_ascii_case("enabled"))
            .collect();
        let mut kept = Vec::new();
        for s in all_enabled {
            if !include_dev_and_payg && is_dev_or_payg_subscription(&s) {
                excluded_dev_payg += 1;
                continue;
            }
            kept.push(s.id.0);
        }
        kept
    } else {
        db::tracked_subscription_ids(&state.pool).await?
    };

    if sub_ids.is_empty() {
        db::finish_scan_run(
            &state.pool,
            &scan_id,
            "empty_scope",
            Some("no accessible or tracked subscriptions"),
        )
        .await?;
        return Ok(NetworkScanSummary {
            scan_id,
            subscriptions_scanned: 0,
            subscriptions_excluded_dev_payg: excluded_dev_payg,
            resources_scanned: 0,
            failing: 0,
            passing: 0,
            unknown: 0,
        });
    }

    let collector = Collector::new();
    let mut resources = match collector
        .collect_network_exposable_resources(&sub_ids, &scan_id)
        .await
    {
        Ok(r) => r,
        Err(e) => {
            let _ = db::finish_scan_run(&state.pool, &scan_id, "failed", Some(&e.to_string())).await;
            return Err(e);
        }
    };

    collector.enrich_child_acls(&mut resources).await;

    for obs in &resources {
        if let Err(e) = db::insert_observation(&state.pool, obs).await {
            warn!("failed to persist observation {}: {e}", obs.resource_id);
        }
    }

    let results = evaluate_and_persist(state, &resources).await?;

    let failing = results
        .iter()
        .filter(|r| r.outcome == estatetrace_core::EvalOutcome::Fail)
        .count();
    let passing = results
        .iter()
        .filter(|r| r.outcome == estatetrace_core::EvalOutcome::Pass)
        .count();
    let unknown = results
        .iter()
        .filter(|r| r.outcome == estatetrace_core::EvalOutcome::Unknown)
        .count();

    db::finish_scan_run(&state.pool, &scan_id, "complete", None).await?;
    info!(
        "network exposure scan {scan_id} complete: {} resources ({failing} fail, {passing} pass, {unknown} unknown)",
        results.len()
    );

    Ok(NetworkScanSummary {
        scan_id,
        subscriptions_scanned: sub_ids.len(),
        subscriptions_excluded_dev_payg: excluded_dev_payg,
        resources_scanned: results.len(),
        failing,
        passing,
        unknown,
    })
}

/// Re-evaluate stored latest network-exposable observations against current Known Networks & Service Tags
/// without re-querying Azure.
pub async fn reevaluate_network_exposure(state: &AppState) -> Result<usize> {
    let latest = db::list_latest_resources(&state.pool).await?;
    let network_obs: Vec<_> = latest
        .into_iter()
        .filter(|o| {
            let lower = o.resource_type.to_ascii_lowercase();
            NETWORK_EXPOSABLE_TYPES.iter().any(|t| *t == lower)
        })
        .collect();
    if network_obs.is_empty() {
        return Ok(0);
    }
    let results = evaluate_and_persist(state, &network_obs).await?;
    Ok(results.len())
}

async fn evaluate_and_persist(
    state: &AppState,
    resources: &[estatetrace_core::ResourceObservation],
) -> Result<Vec<NetworkExposureResult>> {
    let known = db::list_known_networks(&state.pool).await?;
    let catalog = load_service_tags(&state.profile);
    let ms_index = ServiceTagIndex::from_catalog(&catalog);
    let cfg = state.settings.read().await.network_eval.clone();

    let mut results = Vec::with_capacity(resources.len());
    for obs in resources {
        let res = evaluate_resource_network_acl(obs, &known, &ms_index, &cfg);
        // Also persist a NET-001 Evaluation so it integrates with Compliance & Resource Detail.
        let ev = Evaluation {
            id: Uuid::new_v4().to_string(),
            observation_id: obs.id.clone(),
            resource_id: ResourceId::new(obs.resource_id.0.clone()),
            control_id: "NET-001".into(),
            control_revision: "1".into(),
            outcome: res.outcome.clone(),
            severity: Severity::High,
            evidence: json!({
                "verdict": res.verdict,
                "public_network_access": res.public_network_access,
                "default_action": res.default_action,
                "offending_entries": res.offending_entries,
                "known_network_matches": res.known_network_matches,
                "microsoft_excluded": res.microsoft_excluded,
                "notes": res.notes,
            }),
            evaluated_at: Utc::now(),
        };
        let _ = db::insert_evaluation(&state.pool, &ev).await;
        results.push(res);
    }

    db::replace_network_exposure_findings(&state.pool, &results).await?;
    Ok(results)
}
