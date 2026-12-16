use estatetrace_core::*;
use estatetrace_policy::{
    evaluate_pack_on_resources, evaluate_pack_on_resources_with_rules, parse_pack_yaml,
};
use chrono::Utc;
use serde_json::json;

#[test]
fn ac03_pack_revision_appears_on_finding() {
    let yaml = r#"
schema_version: 1
id: TEST
name: Test
revision: "9"
owner: QA
controls:
  - id: T-1
    source: { document: "Std", revision: "9", clause: "1.1" }
    owner: QA
    severity: low
    applies_to: {}
    check: { field: tags.CostCenter, operator: nonempty }
example_cases: []
"#;
    let pack = parse_pack_yaml(yaml).unwrap();
    let obs = ResourceObservation {
        id: "o1".into(),
        provider: Provider::Azure,
        resource_id: ResourceId::new("/subscriptions/s/resourceGroups/rg/providers/Microsoft.Storage/storageAccounts/sa"),
        tenant_id: TenantId::new("t"),
        subscription_id: SubscriptionId::new("s"),
        resource_type: "Microsoft.Storage/storageAccounts".into(),
        name: "sa".into(),
        location: Some("eastus".into()),
        resource_group: Some("rg".into()),
        tags: json!({ "CostCenter": "" }),
        properties: json!({}),
        scan_id: "scan".into(),
        observation_time: Utc::now(),
        evidence_available: true,
        lifecycle_epoch: 1,
    };
    let evals = evaluate_pack_on_resources(&pack.controls, &pack.revision, &[obs]);
    assert_eq!(evals.len(), 1);
    assert_eq!(evals[0].control_revision, "9");
    assert_eq!(evals[0].outcome, EvalOutcome::Fail);
}

#[test]
fn applies_to_environment_marks_nonprod_inapplicable() {
    let yaml = r#"
schema_version: 1
id: ENV-TEST
name: Env Test
revision: "1"
owner: QA
controls:
  - id: PROD-ONLY
    source: { document: "Std", revision: "1", clause: "2.1" }
    owner: QA
    severity: high
    applies_to: { environment: prod }
    check: { field: tags.CostCenter, operator: nonempty }
example_cases: []
"#;
    let pack = parse_pack_yaml(yaml).unwrap();
    let nonprod_obs = ResourceObservation {
        id: "o-dev".into(),
        provider: Provider::Azure,
        resource_id: ResourceId::new("/subscriptions/sub-dev/resourceGroups/rg/providers/Microsoft.Storage/storageAccounts/sa1"),
        tenant_id: TenantId::new("t"),
        subscription_id: SubscriptionId::new("sub-dev"),
        resource_type: "Microsoft.Storage/storageAccounts".into(),
        name: "sa1".into(),
        location: Some("eastus".into()),
        resource_group: Some("rg".into()),
        tags: json!({}),
        properties: json!({}),
        scan_id: "scan".into(),
        observation_time: Utc::now(),
        evidence_available: true,
        lifecycle_epoch: 1,
    };
    let prod_obs = ResourceObservation {
        id: "o-prod".into(),
        subscription_id: SubscriptionId::new("sub-prod"),
        resource_id: ResourceId::new("/subscriptions/sub-prod/resourceGroups/rg/providers/Microsoft.Storage/storageAccounts/sa2"),
        ..nonprod_obs.clone()
    };
    let rules = vec![
        ClassificationRule {
            id: "r-prod".into(),
            kind: ClassificationRuleKind::Subscription,
            subscription_id: Some(SubscriptionId::new("sub-prod")),
            resource_group: None,
            tag_key: None,
            tag_value: None,
            environment: EnvironmentClass::Prod,
            priority: 10,
        },
        ClassificationRule {
            id: "r-dev".into(),
            kind: ClassificationRuleKind::Subscription,
            subscription_id: Some(SubscriptionId::new("sub-dev")),
            resource_group: None,
            tag_key: None,
            tag_value: None,
            environment: EnvironmentClass::NonProd,
            priority: 10,
        },
    ];
    let evals = evaluate_pack_on_resources_with_rules(
        &pack.controls,
        &pack.revision,
        &[nonprod_obs, prod_obs],
        &rules,
    );
    assert_eq!(evals.len(), 2);
    assert_eq!(evals[0].outcome, EvalOutcome::Inapplicable);
    assert_eq!(evals[1].outcome, EvalOutcome::Fail);
}