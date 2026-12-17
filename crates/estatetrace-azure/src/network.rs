use crate::{arm_access_token, az_json_value, Collector};
use anyhow::{anyhow, Context, Result};
use chrono::Utc;
use estatetrace_core::{
    Provider, ResourceId, ResourceObservation, ServiceTagCatalog, ServiceTagEntry, SubscriptionId,
    TenantId,
};
use futures::stream::{self, StreamExt};
use serde_json::{json, Value};
use tracing::{info, warn};
use uuid::Uuid;

const ARG_SUB_BATCH: usize = 500;
const ARG_PAGE_SIZE: usize = 1000;

pub const NETWORK_EXPOSABLE_TYPES: &[&str] = &[
    "microsoft.storage/storageaccounts",
    "microsoft.keyvault/vaults",
    "microsoft.containerregistry/registries",
    "microsoft.documentdb/databaseaccounts",
    "microsoft.sql/servers",
    "microsoft.dbforpostgresql/servers",
    "microsoft.dbforpostgresql/flexibleservers",
    "microsoft.dbformysql/servers",
    "microsoft.dbformysql/flexibleservers",
    "microsoft.cache/redis",
    "microsoft.synapse/workspaces",
    "microsoft.servicebus/namespaces",
    "microsoft.eventhub/namespaces",
    "microsoft.cognitiveservices/accounts",
    "microsoft.search/searchservices",
    "microsoft.web/sites",
    "microsoft.apimanagement/service",
    "microsoft.containerservice/managedclusters",
    "microsoft.network/publicipaddresses",
    "microsoft.network/networksecuritygroups",
    "microsoft.network/applicationgateways",
    "microsoft.network/loadbalancers",
];

impl Collector {
    /// Query Azure Resource Graph across a batch of subscriptions for all network-exposable resource types.
    pub async fn collect_network_exposable_resources(
        &self,
        subscription_ids: &[String],
        scan_id: &str,
    ) -> Result<Vec<ResourceObservation>> {
        if subscription_ids.is_empty() {
            return Ok(vec![]);
        }
        let type_list = NETWORK_EXPOSABLE_TYPES
            .iter()
            .map(|t| format!("'{t}'"))
            .collect::<Vec<_>>()
            .join(", ");
        let query = format!(
            "Resources | where tolower(type) in ({type_list}) | order by id asc | project id, name, type, location, resourceGroup, subscriptionId, tenantId, tags, properties, kind, sku, identity, plan, zones, managedBy, extendedLocation"
        );

        let now = Utc::now();
        let mut all = Vec::new();

        for chunk in subscription_ids.chunks(ARG_SUB_BATCH) {
            let mut skip_token: Option<String> = None;
            loop {
                let mut body = json!({
                    "subscriptions": chunk,
                    "query": query,
                    "options": { "resultFormat": "objectArray", "$top": ARG_PAGE_SIZE }
                });
                if let Some(ref tok) = skip_token {
                    body["options"]["$skipToken"] = json!(tok);
                }

                let data = self
                    .arg_query_with_retry(body)
                    .await
                    .context("resource graph network exposure query")?;

                let arr = data
                    .get("data")
                    .and_then(|v| v.as_array())
                    .cloned()
                    .unwrap_or_default();
                for row in arr {
                    let rid = row
                        .get("id")
                        .and_then(|v| v.as_str())
                        .unwrap_or_default()
                        .to_string();
                    if rid.is_empty() {
                        continue;
                    }
                    let sub_id = row
                        .get("subscriptionId")
                        .and_then(|v| v.as_str())
                        .unwrap_or_default()
                        .to_string();
                    let tenant_id = row
                        .get("tenantId")
                        .and_then(|v| v.as_str())
                        .unwrap_or_default()
                        .to_string();
                    all.push(ResourceObservation {
                        id: Uuid::new_v4().to_string(),
                        provider: Provider::Azure,
                        resource_id: ResourceId::new(rid),
                        tenant_id: TenantId::new(tenant_id),
                        subscription_id: SubscriptionId::new(sub_id),
                        resource_type: row
                            .get("type")
                            .and_then(|v| v.as_str())
                            .unwrap_or("unknown")
                            .to_string(),
                        name: row
                            .get("name")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_string(),
                        location: row
                            .get("location")
                            .and_then(|v| v.as_str())
                            .map(|s| s.to_string()),
                        resource_group: row
                            .get("resourceGroup")
                            .and_then(|v| v.as_str())
                            .map(|s| s.to_string()),
                        tags: row.get("tags").cloned().unwrap_or(json!({})),
                        properties: row.get("properties").cloned().unwrap_or(json!({})),
                        scan_id: scan_id.to_string(),
                        observation_time: now,
                        evidence_available: true,
                        lifecycle_epoch: 1,
                        arm_meta: crate::arm_meta_from_row(&row),
                    });
                }

                skip_token = data
                    .get("$skipToken")
                    .or_else(|| data.pointer("/options/$skipToken"))
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string());
                if skip_token.is_none() {
                    break;
                }
            }
        }

        info!(
            "collected {} network-exposable resources across {} subscriptions",
            all.len(),
            subscription_ids.len()
        );
        Ok(all)
    }

    /// Fetch child firewall / networkRuleSet / web-config ACLs that Resource Graph omits on parent resources.
    pub async fn enrich_child_acls(&self, resources: &mut [ResourceObservation]) {
        let targets: Vec<(usize, String, ChildAclKind)> = resources
            .iter()
            .enumerate()
            .filter_map(|(idx, obs)| {
                // Skip resources already confirmed publicNetworkAccess == Disabled
                if obs
                    .properties
                    .get("publicNetworkAccess")
                    .and_then(|v| v.as_str())
                    .map(|s| s.eq_ignore_ascii_case("disabled"))
                    .unwrap_or(false)
                {
                    return None;
                }
                let kind = child_acl_kind(&obs.resource_type)?;
                Some((idx, obs.resource_id.0.clone(), kind))
            })
            .collect();

        if targets.is_empty() {
            return;
        }

        let token = match arm_access_token().await {
            Ok(t) => t,
            Err(e) => {
                warn!("unable to obtain ARM token for child ACL enrichment: {e}");
                for (idx, _, _) in targets {
                    if let Some(obj) = resources[idx].properties.as_object_mut() {
                        obj.insert(
                            "_estatetrace_acl_error".into(),
                            json!(format!("ARM token unavailable: {e}")),
                        );
                    }
                }
                return;
            }
        };

        let results: Vec<(usize, Result<Value, String>)> = stream::iter(targets)
            .map(|(idx, rid, kind)| {
                let client = self.client.clone();
                let tok = token.clone();
                async move {
                    let res = fetch_child_acl(&client, &tok, &rid, kind).await;
                    (idx, res)
                }
            })
            .buffer_unordered(12)
            .collect()
            .await;

        for (idx, res) in results {
            if let Some(obj) = resources[idx].properties.as_object_mut() {
                match res {
                    Ok(val) => {
                        obj.insert("_estatetrace_child_acls".into(), val);
                    }
                    Err(err) => {
                        obj.insert("_estatetrace_acl_error".into(), json!(err));
                    }
                }
            }
        }
    }
}

#[derive(Clone, Copy)]
enum ChildAclKind {
    SqlFirewall,
    PostgresSingleFirewall,
    PostgresFlexibleFirewall,
    MysqlSingleFirewall,
    MysqlFlexibleFirewall,
    RedisFirewall,
    SynapseFirewall,
    ServiceBusNetworkRuleSet,
    EventHubNetworkRuleSet,
    WebSiteConfig,
}

fn child_acl_kind(rtype: &str) -> Option<ChildAclKind> {
    match rtype.to_ascii_lowercase().as_str() {
        "microsoft.sql/servers" => Some(ChildAclKind::SqlFirewall),
        "microsoft.dbforpostgresql/servers" => Some(ChildAclKind::PostgresSingleFirewall),
        "microsoft.dbforpostgresql/flexibleservers" => Some(ChildAclKind::PostgresFlexibleFirewall),
        "microsoft.dbformysql/servers" => Some(ChildAclKind::MysqlSingleFirewall),
        "microsoft.dbformysql/flexibleservers" => Some(ChildAclKind::MysqlFlexibleFirewall),
        "microsoft.cache/redis" => Some(ChildAclKind::RedisFirewall),
        "microsoft.synapse/workspaces" => Some(ChildAclKind::SynapseFirewall),
        "microsoft.servicebus/namespaces" => Some(ChildAclKind::ServiceBusNetworkRuleSet),
        "microsoft.eventhub/namespaces" => Some(ChildAclKind::EventHubNetworkRuleSet),
        "microsoft.web/sites" => Some(ChildAclKind::WebSiteConfig),
        _ => None,
    }
}

async fn fetch_child_acl(
    client: &reqwest::Client,
    token: &str,
    resource_id: &str,
    kind: ChildAclKind,
) -> Result<Value, String> {
    let suffix = match kind {
        ChildAclKind::SqlFirewall => "/firewallRules?api-version=2021-11-01",
        ChildAclKind::PostgresSingleFirewall => "/firewallRules?api-version=2017-12-01",
        ChildAclKind::PostgresFlexibleFirewall => "/firewallRules?api-version=2022-12-01",
        ChildAclKind::MysqlSingleFirewall => "/firewallRules?api-version=2017-12-01",
        ChildAclKind::MysqlFlexibleFirewall => "/firewallRules?api-version=2021-05-01",
        ChildAclKind::RedisFirewall => "/firewallRules?api-version=2023-08-01",
        ChildAclKind::SynapseFirewall => "/firewallRules?api-version=2021-06-01",
        ChildAclKind::ServiceBusNetworkRuleSet => {
            "/networkRuleSets/default?api-version=2022-10-01-preview"
        }
        ChildAclKind::EventHubNetworkRuleSet => {
            "/networkRuleSets/default?api-version=2022-10-01-preview"
        }
        ChildAclKind::WebSiteConfig => "/config/web?api-version=2022-09-01",
    };

    let url = format!("https://management.azure.com{resource_id}{suffix}");
    let resp = client
        .get(&url)
        .bearer_auth(token)
        .send()
        .await
        .map_err(|e| e.to_string())?;
    let status = resp.status();
    let text = resp.text().await.map_err(|e| e.to_string())?;
    if !status.is_success() {
        return Err(format!("ARM HTTP {status}"));
    }
    let body: Value = serde_json::from_str(&text).map_err(|e| e.to_string())?;

    match kind {
        ChildAclKind::SqlFirewall
        | ChildAclKind::PostgresSingleFirewall
        | ChildAclKind::PostgresFlexibleFirewall
        | ChildAclKind::MysqlSingleFirewall
        | ChildAclKind::MysqlFlexibleFirewall
        | ChildAclKind::RedisFirewall
        | ChildAclKind::SynapseFirewall => {
            let arr = body.get("value").cloned().unwrap_or_else(|| json!([]));
            Ok(json!({ "firewallRules": arr }))
        }
        ChildAclKind::ServiceBusNetworkRuleSet | ChildAclKind::EventHubNetworkRuleSet => {
            let props = body.get("properties").cloned().unwrap_or(body);
            Ok(json!({
                "publicNetworkAccess": props.get("publicNetworkAccess"),
                "networkRuleSet": props,
            }))
        }
        ChildAclKind::WebSiteConfig => {
            let props = body.get("properties").cloned().unwrap_or(body);
            Ok(json!({
                "ipSecurityRestrictions": props.get("ipSecurityRestrictions").cloned().unwrap_or_else(|| json!([])),
                "ipSecurityRestrictionsDefaultAction": props.get("ipSecurityRestrictionsDefaultAction"),
            }))
        }
    }
}

/// Fetch official Microsoft Azure Service Tags via Azure CLI (`az network list-service-tags`).
pub async fn fetch_microsoft_service_tags(location: &str) -> Result<ServiceTagCatalog> {
    info!("fetching Azure Service Tags for location {location}");
    let val = az_json_value(&[
        "network",
        "list-service-tags",
        "--location",
        location,
        "-o",
        "json",
    ])
    .await
    .context("az network list-service-tags failed")?;
    parse_service_tags_json(&val, &format!("az_cli:{location}"))
}

/// Parse either `az network list-service-tags` output or Microsoft's downloaded `ServiceTags_Public_*.json`.
pub fn parse_service_tags_json(val: &Value, source: &str) -> Result<ServiceTagCatalog> {
    let values = val
        .get("values")
        .and_then(|v| v.as_array())
        .ok_or_else(|| anyhow!("service tags JSON missing 'values' array"))?;

    let mut tags = Vec::with_capacity(values.len());
    for entry in values {
        let name = entry
            .get("name")
            .or_else(|| entry.get("id"))
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        if name.is_empty() {
            continue;
        }
        let prefixes: Vec<String> = entry
            .pointer("/properties/addressPrefixes")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str().map(|s| s.to_string()))
                    .collect()
            })
            .unwrap_or_default();
        if !prefixes.is_empty() {
            tags.push(ServiceTagEntry { name, prefixes });
        }
    }

    Ok(ServiceTagCatalog {
        refreshed_at: Some(Utc::now()),
        source: source.to_string(),
        tags,
    })
}
