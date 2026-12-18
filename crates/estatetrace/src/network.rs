use crate::state::AppState;
use anyhow::Result;
use estatetrace_azure::{
    discover_tenants_and_subscriptions, Collector, NETWORK_EXPOSABLE_TYPES,
};
use estatetrace_core::{
    evaluate_resource_network_acl, is_dev_or_payg_subscription, merge_discovered_scope,
    NetworkExposureResult,
    ServiceTagCatalog, ServiceTagIndex, SubscriptionInfo,
};
use estatetrace_db as db;
use serde::Serialize;
use std::collections::{BTreeSet, HashSet};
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

    // M10: every error exit after the run row exists finishes the run as failed.
    match run_network_scan_body(state, scan_id.clone(), all_accessible_in_tenant, include_dev_and_payg)
        .await
    {
        Ok(summary) => Ok(summary),
        Err(e) => {
            if let Err(fe) =
                db::finish_scan_run(&state.pool, &scan_id, "failed", Some(&e.to_string())).await
            {
                warn!("could not mark network scan {scan_id} failed: {fe}");
            }
            Err(e)
        }
    }
}

async fn run_network_scan_body(
    state: &AppState,
    scan_id: String,
    all_accessible_in_tenant: bool,
    include_dev_and_payg: bool,
) -> Result<NetworkScanSummary> {
    if all_accessible_in_tenant {
        // Refresh discovery so newly added subscriptions in the tenant are included.
        apply_discovery(state, discover_tenants_and_subscriptions().await).await?;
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
    let mut resources = collector
        .collect_network_exposable_resources(&sub_ids, &scan_id)
        .await?;

    collector.enrich_child_acls(&mut resources).await;

    for obs in &resources {
        if let Err(e) = db::insert_observation(&state.pool, obs).await {
            warn!("failed to persist observation {}: {e}", obs.resource_id);
        }
    }

    let results = evaluate_and_persist(state, &resources, &sub_ids).await?;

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
    let existing_subs: Vec<String> = existing.iter().map(|f| f.subscription_id.clone()).collect();
    let existing_ids: HashSet<String> = existing.into_iter().map(|f| f.resource_id).collect();
    let latest = db::list_latest_resources(&state.pool).await?;
    let all_subs = db::list_subscriptions(&state.pool).await.unwrap_or_default();
    let network_obs = reevaluation_candidates(&existing_ids, latest, &all_subs);
    if network_obs.is_empty() {
        return Ok(0);
    }
    // Replace exactly the subscriptions this re-evaluation can speak for: those of the existing
    // findings (so a resource that vanished still drops out) and those it re-evaluated.
    let scanned: Vec<String> = existing_subs
        .into_iter()
        .chain(network_obs.iter().map(|o| o.subscription_id.0.clone()))
        .collect::<BTreeSet<String>>()
        .into_iter()
        .collect();
    let results = evaluate_and_persist(state, &network_obs, &scanned).await?;
    Ok(results.len())
}

/// Which stored observations a re-evaluation covers: the resources of the existing findings, or,
/// with no findings yet, every network-exposable resource in a subscription a scan would include.
fn reevaluation_candidates(
    existing_ids: &HashSet<String>,
    latest: Vec<estatetrace_core::ResourceObservation>,
    all_subs: &[SubscriptionInfo],
) -> Vec<estatetrace_core::ResourceObservation> {
    if !existing_ids.is_empty() {
        return latest
            .into_iter()
            .filter(|o| existing_ids.contains(&o.resource_id.0))
            .collect();
    }
    let (allowed_subs, _) = select_network_scan_subscriptions(all_subs, &[], true, false);
    let allowed_set: HashSet<String> = allowed_subs.into_iter().collect();
    latest
        .into_iter()
        .filter(|o| {
            let lower = o.resource_type.to_ascii_lowercase();
            // An empty allowed set (every subscription DEV/PAYG-excluded) admits nothing; it must
            // not short-circuit to "admit everything" (review M16).
            NETWORK_EXPOSABLE_TYPES.iter().any(|t| *t == lower)
                && allowed_set.contains(&o.subscription_id.0)
        })
        .collect()
}

/// Persist a discovery refresh. A failed discovery is an error: the scan must not continue on a
/// silently stale subscription list (spec §7). Metadata the refresh could not read keeps the
/// stored quota ID and tags, so DEV/PAYG exclusion keeps working (review M7).
async fn apply_discovery(
    state: &AppState,
    discovered: Result<(Vec<estatetrace_core::TenantInfo>, Vec<SubscriptionInfo>)>,
) -> Result<()> {
    let (tenants, subs) = discovered?;
    let previous_tenants = db::list_tenants(&state.pool).await?;
    let previous_subs = db::list_subscriptions(&state.pool).await?;
    let (tenants, subs) =
        merge_discovered_scope(tenants, subs, &previous_tenants, &previous_subs);
    for t in &tenants {
        db::upsert_tenant(&state.pool, t).await?;
    }
    for s in &subs {
        db::upsert_subscription(&state.pool, s).await?;
    }
    Ok(())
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
    scanned: &[String],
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

    // M6: replace only the subscriptions this run covered; other subscriptions' results stay.
    db::replace_network_exposure_findings_for(&state.pool, scanned, &results).await?;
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

#[cfg(test)]
mod scan_fix_tests {
    use super::*;
    use estatetrace_core::{
        EvalOutcome, NetworkAclVerdict, Provider, ResourceId, ResourceObservation, SubscriptionId,
        TenantId, TenantInfo,
    };
    use serde_json::json;

    async fn test_state() -> (tempfile::TempDir, AppState) {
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
        (dir, state)
    }

    fn subscription(id: &str, name: &str, quota: Option<&str>) -> SubscriptionInfo {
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

    fn storage(name: &str, sub: &str) -> ResourceObservation {
        ResourceObservation {
            id: format!("obs-{name}"),
            provider: Provider::Azure,
            resource_id: ResourceId::new(format!(
                "/subscriptions/{sub}/resourceGroups/rg/providers/Microsoft.Storage/storageAccounts/{name}"
            )),
            tenant_id: TenantId::new("t-1"),
            subscription_id: SubscriptionId::new(sub),
            resource_type: "microsoft.storage/storageaccounts".into(),
            name: name.into(),
            location: Some("eastus2".into()),
            resource_group: Some("rg".into()),
            tags: json!({}),
            properties: json!({ "properties": { "publicNetworkAccess": "Disabled" } }),
            scan_id: "scan-1".into(),
            observation_time: chrono::Utc::now(),
            evidence_available: true,
            lifecycle_epoch: 1,
            arm_meta: json!({}),
        }
    }

    fn finding(resource_id: &str, sub: &str) -> NetworkExposureResult {
        NetworkExposureResult {
            resource_id: resource_id.into(),
            subscription_id: sub.into(),
            tenant_id: "t-1".into(),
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
            evaluated_at: chrono::Utc::now(),
        }
    }

    // AC-M6: a scan of sub-y leaves sub-x's findings intact.
    #[tokio::test]
    async fn m6_network_scan_keeps_findings_of_unscanned_subscriptions() {
        let (_dir, state) = test_state().await;
        db::replace_network_exposure_findings_for(
            &state.pool,
            &["sub-x".to_string(), "sub-y".to_string()],
            &[finding("res-x", "sub-x"), finding("res-y-old", "sub-y")],
        )
        .await
        .unwrap();

        evaluate_and_persist(&state, &[storage("acct-y", "sub-y")], &["sub-y".to_string()])
            .await
            .unwrap();

        let mut names: Vec<String> = db::list_network_exposure_findings(&state.pool)
            .await
            .unwrap()
            .into_iter()
            .map(|r| r.name)
            .collect();
        names.sort();
        assert_eq!(names, vec!["acct-y".to_string(), "res-x".to_string()]);
    }

    // AC-M7: failed discovery is an error and leaves stored subscriptions unchanged.
    #[tokio::test]
    async fn m7_failed_discovery_returns_err_and_changes_nothing() {
        let (_dir, state) = test_state().await;
        db::upsert_subscription(&state.pool, &subscription("sub-a", "A", Some("EnterpriseAgreement_2014-09-01")))
            .await
            .unwrap();

        let err = apply_discovery(&state, Err(anyhow::anyhow!("az not signed in"))).await;

        assert!(err.is_err());
        let subs = db::list_subscriptions(&state.pool).await.unwrap();
        assert_eq!(subs.len(), 1);
        assert_eq!(subs[0].quota_id.as_deref(), Some("EnterpriseAgreement_2014-09-01"));
    }

    // AC-M7: a refresh that could not read metadata keeps the stored quota id and tags.
    #[tokio::test]
    async fn m7_unread_metadata_keeps_stored_quota_and_tags() {
        let (_dir, state) = test_state().await;
        let mut stored = subscription("sub-a", "A", Some("MSDN_2014-09-01"));
        stored.tags = json!({ "owner": "ops" });
        db::upsert_subscription(&state.pool, &stored).await.unwrap();

        let mut refreshed = subscription("sub-a", "A", None);
        refreshed.metadata_read = false;
        let tenant = TenantInfo {
            id: TenantId::new("t-1"),
            name: "Tenant".into(),
            needs_sign_in: false,
            last_refresh: None,
            access_issue: None,
        };
        apply_discovery(&state, Ok((vec![tenant], vec![refreshed]))).await.unwrap();

        let subs = db::list_subscriptions(&state.pool).await.unwrap();
        assert_eq!(subs[0].quota_id.as_deref(), Some("MSDN_2014-09-01"));
        assert_eq!(subs[0].tags, json!({ "owner": "ops" }));
    }

    // AC-M16: with no findings and every subscription DEV/PAYG-excluded, nothing is evaluated.
    #[test]
    fn m16_all_excluded_subscriptions_evaluate_zero_resources() {
        let subs = vec![
            subscription("sub-payg", "Sandbox", Some("PayAsYouGo_2014-09-01")),
            subscription("sub-vs", "Team", Some("MSDN_2014-09-01")),
        ];
        let latest = vec![storage("a", "sub-payg"), storage("b", "sub-vs")];

        let picked = reevaluation_candidates(&HashSet::new(), latest, &subs);

        assert_eq!(picked.len(), 0);
    }

    // AC-M16 control: an allowed subscription is still re-evaluated.
    #[test]
    fn m16_allowed_subscription_is_still_reevaluated() {
        let subs = vec![
            subscription("sub-prod", "Prod", Some("EnterpriseAgreement_2014-09-01")),
            subscription("sub-payg", "Sandbox", Some("PayAsYouGo_2014-09-01")),
        ];
        let latest = vec![storage("a", "sub-prod"), storage("b", "sub-payg")];

        let picked = reevaluation_candidates(&HashSet::new(), latest, &subs);

        assert_eq!(picked.len(), 1);
        assert_eq!(picked[0].name, "a");
    }

    // AC-M10: a database error before collection still finishes the run as failed.
    #[tokio::test]
    async fn m10_network_scan_error_finishes_run_failed() {
        let (_dir, state) = test_state().await;
        sqlx::query("ALTER TABLE subscriptions RENAME TO subscriptions_gone")
            .execute(&state.pool)
            .await
            .unwrap();

        assert!(run_network_exposure_scan(&state, false, false).await.is_err());

        let row: (Option<String>, String) = sqlx::query_as(
            "SELECT finished_at, completeness FROM scan_runs WHERE source = 'azure_network_exposure'",
        )
        .fetch_one(&state.pool)
        .await
        .unwrap();
        assert!(row.0.is_some(), "run must be finished, not left running");
        assert_eq!(row.1, "failed");
    }
}
