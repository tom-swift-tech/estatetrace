use crate::state::AppState;
use anyhow::Result;
use estatetrace_azure::{
    discover_tenants_and_subscriptions, Collector, NETWORK_EXPOSABLE_TYPES,
};
use estatetrace_core::{
    evaluate_resource_network_acl, is_dev_or_payg_subscription, NetworkExposureResult,
    ServiceTagCatalog, ServiceTagIndex, SubscriptionInfo,
};
use estatetrace_db as db;
use serde::Serialize;
use std::collections::HashSet;
use std::path::Path;
use tracing::{info, warn};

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

    if all_accessible_in_tenant {
        // Refresh discovery so newly added subscriptions in the tenant are included.
        if let Ok((tenants, subs)) = discover_tenants_and_subscriptions().await {
            for t in &tenants {
                let _ = db::upsert_tenant(&state.pool, t).await;
            }
            for s in &subs {
                let _ = db::upsert_subscription(&state.pool, s).await;
            }
        }
    }

    let all_subs = db::list_subscriptions(&state.pool).await?;
    let tracked_ids = if all_accessible_in_tenant {
        Vec::new()
    } else {
        db::tracked_subscription_ids(&state.pool).await?
    };
    let (sub_ids, excluded_dev_payg) = select_network_scan_subscriptions(
        &all_subs,
        &tracked_ids,
        all_accessible_in_tenant,
        include_dev_and_payg,
    );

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
/// without re-querying Azure. Preserves the resource set of the existing network exposure findings so
/// saving/deleting a Known Network never pulls excluded DEV/PAYG or out-of-scope subscriptions back in.
pub async fn reevaluate_network_exposure(state: &AppState) -> Result<usize> {
    let existing = db::list_network_exposure_findings(&state.pool).await?;
    let existing_ids: HashSet<String> = existing.into_iter().map(|f| f.resource_id).collect();
    let latest = db::list_latest_resources(&state.pool).await?;
    let network_obs: Vec<_> = if !existing_ids.is_empty() {
        latest
            .into_iter()
            .filter(|o| existing_ids.contains(&o.resource_id.0))
            .collect()
    } else {
        let all_subs = db::list_subscriptions(&state.pool).await.unwrap_or_default();
        let (allowed_subs, _) = select_network_scan_subscriptions(&all_subs, &[], true, false);
        let allowed_set: HashSet<String> = allowed_subs.into_iter().collect();
        latest
            .into_iter()
            .filter(|o| {
                let lower = o.resource_type.to_ascii_lowercase();
                NETWORK_EXPOSABLE_TYPES.iter().any(|t| *t == lower)
                    && (allowed_set.is_empty() || allowed_set.contains(&o.subscription_id.0))
            })
            .collect()
    };
    if network_obs.is_empty() {
        return Ok(0);
    }
    let results = evaluate_and_persist(state, &network_obs).await?;
    Ok(results.len())
}

/// Apply subscription selection and DEV/VS/PAYG exclusion consistently across both
/// all-accessible and tracked-only scan modes.
pub fn select_network_scan_subscriptions(
    all_subs: &[SubscriptionInfo],
    tracked_ids: &[String],
    all_accessible_in_tenant: bool,
    include_dev_and_payg: bool,
) -> (Vec<String>, usize) {
    let tracked_set: HashSet<&str> = tracked_ids.iter().map(|s| s.as_str()).collect();
    let mut kept = Vec::new();
    let mut excluded_dev_payg = 0usize;

    for s in all_subs {
        if all_accessible_in_tenant {
            if !s.state.eq_ignore_ascii_case("enabled") {
                continue;
            }
        } else if !tracked_set.contains(s.id.as_str()) {
            continue;
        }
        if !include_dev_and_payg && is_dev_or_payg_subscription(s) {
            excluded_dev_payg += 1;
            continue;
        }
        kept.push(s.id.0.clone());
    }
    (kept, excluded_dev_payg)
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
        results.push(res);
    }

    db::replace_network_exposure_findings(&state.pool, &results).await?;
    Ok(results)
}

#[cfg(test)]
mod tests {
    use super::*;
    use estatetrace_core::{SubscriptionId, TenantId};
    use serde_json::json;

    fn sub(id: &str, name: &str, quota: Option<&str>) -> SubscriptionInfo {
        SubscriptionInfo {
            id: SubscriptionId::new(id),
            tenant_id: TenantId::new("t-1"),
            name: name.into(),
            state: "Enabled".into(),
            quota_id: quota.map(|s| s.into()),
            tags: json!({}),
            access_issue: None,
            last_refresh: None,
            metadata_read: true,
        }
    }

    #[test]
    fn tracked_only_still_excludes_dev_and_payg_by_default() {
        let subs = vec![
            sub("sub-prod", "Prod Core", Some("EnterpriseAgreement_2014-09-01")),
            sub("sub-vs", "Visual Studio Enterprise", Some("MSDN_2014-09-01")),
            sub("sub-payg", "Team Sandbox", Some("PayAsYouGo_2014-09-01")),
        ];
        let tracked = vec!["sub-prod".into(), "sub-vs".into(), "sub-payg".into()];

        let (kept, excluded) = select_network_scan_subscriptions(&subs, &tracked, false, false);
        assert_eq!(kept, vec!["sub-prod"]);
        assert_eq!(excluded, 2);

        let (kept_all, excluded_all) =
            select_network_scan_subscriptions(&subs, &tracked, false, true);
        assert_eq!(kept_all.len(), 3);
        assert_eq!(excluded_all, 0);
    }
}
