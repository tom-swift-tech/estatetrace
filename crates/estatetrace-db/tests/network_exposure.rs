use chrono::Utc;
use estatetrace_core::{
    AclEntryResult, EvalOutcome, NetworkAclVerdict, NetworkExposureResult, SubscriptionId,
    SubscriptionInfo, TenantId, TenantInfo,
};
use estatetrace_db as db;
use serde_json::json;

fn finding(
    resource_id: &str,
    name: &str,
    subscription_id: &str,
    resource_type: &str,
    verdict: NetworkAclVerdict,
    outcome: EvalOutcome,
    offending_ip: Option<&str>,
) -> NetworkExposureResult {
    NetworkExposureResult {
        resource_id: resource_id.into(),
        subscription_id: subscription_id.into(),
        subscription_name: None,
        tenant_id: "tenant-1".into(),
        resource_type: resource_type.into(),
        name: name.into(),
        resource_group: None,
        location: None,
        verdict,
        outcome,
        public_network_access: None,
        default_action: None,
        bypass: None,
        offending_entries: offending_ip
            .map(|raw| {
                vec![AclEntryResult {
                    raw: raw.into(),
                    source_field: "test".into(),
                    rule_name: None,
                    matched_label: None,
                }]
            })
            .unwrap_or_default(),
        known_network_matches: Vec::new(),
        microsoft_excluded: Vec::new(),
        private_matches: Vec::new(),
        notes: Vec::new(),
        evaluated_at: Utc::now(),
    }
}

#[tokio::test]
async fn network_exposure_pages_filter_and_search_in_sqlite() {
    let dir = tempfile::tempdir().unwrap();
    let pool = db::open_db(&dir.path().join("network-exposure.db"))
        .await
        .unwrap();
    db::upsert_tenant(
        &pool,
        &TenantInfo {
            id: TenantId::new("tenant-1"),
            name: "Test Tenant".into(),
            needs_sign_in: false,
            last_refresh: None,
            access_issue: None,
        },
    )
    .await
    .unwrap();
    db::upsert_subscription(
        &pool,
        &SubscriptionInfo {
            id: SubscriptionId::new("sub-a"),
            tenant_id: TenantId::new("tenant-1"),
            name: "Production Platform".into(),
            state: "Enabled".into(),
            quota_id: None,
            tags: json!({}),
            access_issue: None,
            last_refresh: None,
            metadata_read: true,
        },
    )
    .await
    .unwrap();
    let findings = vec![
        finding(
            "resource-1",
            "Alpha",
            "sub-a",
            "microsoft.storage/storageaccounts",
            NetworkAclVerdict::UnrestrictedPublic,
            EvalOutcome::Fail,
            Some("203.0.113.4"),
        ),
        finding(
            "resource-2",
            "Bravo",
            "sub-a",
            "microsoft.keyvault/vaults",
            NetworkAclVerdict::PublicIpAllowed,
            EvalOutcome::Fail,
            Some("198.51.100.10"),
        ),
        finding(
            "resource-3",
            "Charlie",
            "sub-b",
            "microsoft.storage/storageaccounts",
            NetworkAclVerdict::InternalOnly,
            EvalOutcome::Pass,
            None,
        ),
    ];
    db::replace_network_exposure_findings_for(
        &pool,
        &["sub-a".into(), "sub-b".into()],
        &findings,
    )
    .await
    .unwrap();

    let failing = db::NetworkExposureFilter {
        outcome: Some("fail".into()),
        ..Default::default()
    };
    assert_eq!(
        db::count_network_exposure_findings(&pool, &failing)
            .await
            .unwrap(),
        2
    );
    let first_page = db::list_network_exposure_findings_page(&pool, &failing, 1, 0)
        .await
        .unwrap();
    let second_page = db::list_network_exposure_findings_page(&pool, &failing, 1, 1)
        .await
        .unwrap();
    assert_eq!(first_page[0].name, "Alpha");
    assert_eq!(
        first_page[0].subscription_name.as_deref(),
        Some("Production Platform")
    );
    assert_eq!(second_page[0].name, "Bravo");

    let search = db::NetworkExposureFilter {
        outcome: Some("fail".into()),
        subscription_id: Some("SUB-A".into()),
        search: Some("203.0.113.4".into()),
        ..Default::default()
    };
    assert_eq!(
        db::count_network_exposure_findings(&pool, &search)
            .await
            .unwrap(),
        1
    );
    let match_page = db::list_network_exposure_findings_page(&pool, &search, 100, 0)
        .await
        .unwrap();
    assert_eq!(match_page[0].name, "Alpha");

    let name_search = db::NetworkExposureFilter {
        outcome: Some("fail".into()),
        search: Some("Production Platform".into()),
        ..Default::default()
    };
    assert_eq!(
        db::count_network_exposure_findings(&pool, &name_search)
            .await
            .unwrap(),
        2
    );

    let summary = db::network_exposure_summary(&pool).await.unwrap();
    assert!(summary.contains(&("fail".into(), "unrestricted_public".into(), 1)));
    assert!(summary.contains(&("pass".into(), "internal_only".into(), 1)));
}
