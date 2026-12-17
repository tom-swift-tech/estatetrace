use crate::{EvalOutcome, ResourceObservation, SubscriptionInfo};
use chrono::{DateTime, Utc};
use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Operator-configured known network (internal corporate egress, VPN, datacenter, approved partner).
/// Persisted in SQLite so approved CIDRs are configured once and never re-litigated per resource.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KnownNetwork {
    pub id: String,
    pub name: String,
    /// Single IPs ("203.0.113.10"), CIDRs ("198.51.100.0/24"), or ranges ("203.0.113.1-203.0.113.50").
    pub cidrs: Vec<String>,
    /// e.g. "internal", "approved_external", "microsoft_override"
    #[serde(default = "default_kind")]
    pub kind: String,
    #[serde(default)]
    pub owner: Option<String>,
    #[serde(default)]
    pub notes: Option<String>,
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

fn default_kind() -> String {
    "internal".into()
}

fn default_true() -> bool {
    true
}

/// Returns true if the resource type is a managed database service where
/// "Allow Azure services" (0.0.0.0 or networkAclBypass=AzureServices) must always be flagged.
pub fn is_database_resource_type(rtype: &str) -> bool {
    matches!(
        rtype.to_ascii_lowercase().as_str(),
        "microsoft.sql/servers"
            | "microsoft.dbforpostgresql/servers"
            | "microsoft.dbforpostgresql/flexibleservers"
            | "microsoft.dbformysql/servers"
            | "microsoft.dbformysql/flexibleservers"
            | "microsoft.documentdb/databaseaccounts"
            | "microsoft.cache/redis"
            | "microsoft.synapse/workspaces"
    )
}

/// Returns true for Visual Studio, MSDN, Developer/DevTest, and Pay-As-You-Go subscriptions
/// that are excluded by default from tenant-wide network exposure scans unless explicitly enabled.
pub fn is_dev_or_payg_subscription(sub: &SubscriptionInfo) -> bool {
    let name = sub.name.to_ascii_lowercase();
    let quota = sub
        .quota_id
        .as_deref()
        .unwrap_or("")
        .to_ascii_lowercase();

    let name_patterns = [
        "visual studio",
        "msdn",
        "developer",
        "dev/test",
        "devtest",
        "pay-as-you-go",
        "pay as you go",
        "payg",
    ];
    let quota_patterns = [
        "msdn",
        "visualstudio",
        "devtest",
        "payasyougo",
    ];

    name_patterns.iter().any(|p| name.contains(p))
        || quota_patterns.iter().any(|p| quota.contains(p))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkEvalConfig {
    /// Whether Azure SQL/DB "Allow Azure services" (0.0.0.0 - 0.0.0.0) should fail the ACL test.
    #[serde(default = "default_true")]
    pub flag_allow_azure_services: bool,
}

impl Default for NetworkEvalConfig {
    fn default() -> Self {
        Self {
            flag_allow_azure_services: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ServiceTagEntry {
    pub name: String,
    pub prefixes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ServiceTagCatalog {
    pub refreshed_at: Option<DateTime<Utc>>,
    pub source: String,
    pub tags: Vec<ServiceTagEntry>,
}

/// Compiled index of Microsoft Azure Service Tag prefixes for fast CIDR containment checks.
pub struct ServiceTagIndex {
    v4: Vec<(Ipv4Net, String)>,
    v6: Vec<(Ipv6Net, String)>,
    pub refreshed_at: Option<DateTime<Utc>>,
    pub source: String,
}

impl ServiceTagIndex {
    pub fn from_catalog(catalog: &ServiceTagCatalog) -> Self {
        let mut v4 = Vec::new();
        let mut v6 = Vec::new();
        for tag in &catalog.tags {
            for p in &tag.prefixes {
                if let Ok(net) = p.trim().parse::<IpNet>() {
                    match net {
                        IpNet::V4(n) => v4.push((n, tag.name.clone())),
                        IpNet::V6(n) => v6.push((n, tag.name.clone())),
                    }
                }
            }
        }
        Self {
            v4,
            v6,
            refreshed_at: catalog.refreshed_at,
            source: catalog.source.clone(),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.v4.is_empty() && self.v6.is_empty()
    }

    pub fn prefix_count(&self) -> usize {
        self.v4.len() + self.v6.len()
    }

    /// Returns the first Microsoft Service Tag name that completely contains `net`.
    pub fn find_covering_tag(&self, net: &IpNet) -> Option<&str> {
        match net {
            IpNet::V4(target) => {
                // Never treat 0.0.0.0/0 as Microsoft-only.
                if target.prefix_len() == 0 {
                    return None;
                }
                self.v4
                    .iter()
                    .find(|(ms, _)| ms.contains(target))
                    .map(|(_, name)| name.as_str())
            }
            IpNet::V6(target) => {
                if target.prefix_len() == 0 {
                    return None;
                }
                self.v6
                    .iter()
                    .find(|(ms, _)| ms.contains(target))
                    .map(|(_, name)| name.as_str())
            }
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum NetworkAclVerdict {
    PublicDisabled,
    InternalOnly,
    MicrosoftOnly,
    UnrestrictedPublic,
    PublicIpAllowed,
    AllowAzureServices,
    Unreadable,
}

impl NetworkAclVerdict {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::PublicDisabled => "public_disabled",
            Self::InternalOnly => "internal_only",
            Self::MicrosoftOnly => "microsoft_only",
            Self::UnrestrictedPublic => "unrestricted_public",
            Self::PublicIpAllowed => "public_ip_allowed",
            Self::AllowAzureServices => "allow_azure_services",
            Self::Unreadable => "unreadable",
        }
    }

    pub fn outcome(&self, cfg: &NetworkEvalConfig) -> EvalOutcome {
        match self {
            Self::PublicDisabled | Self::InternalOnly | Self::MicrosoftOnly => EvalOutcome::Pass,
            Self::UnrestrictedPublic | Self::PublicIpAllowed => EvalOutcome::Fail,
            Self::AllowAzureServices => {
                if cfg.flag_allow_azure_services {
                    EvalOutcome::Fail
                } else {
                    EvalOutcome::Pass
                }
            }
            Self::Unreadable => EvalOutcome::Unknown,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AclEntryResult {
    pub raw: String,
    pub source_field: String,
    pub rule_name: Option<String>,
    pub matched_label: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkExposureResult {
    pub resource_id: String,
    pub subscription_id: String,
    pub tenant_id: String,
    pub resource_type: String,
    pub name: String,
    pub resource_group: Option<String>,
    pub location: Option<String>,
    pub verdict: NetworkAclVerdict,
    pub outcome: EvalOutcome,
    pub public_network_access: Option<String>,
    pub default_action: Option<String>,
    pub bypass: Option<String>,
    pub offending_entries: Vec<AclEntryResult>,
    pub known_network_matches: Vec<AclEntryResult>,
    pub microsoft_excluded: Vec<AclEntryResult>,
    pub private_matches: Vec<AclEntryResult>,
    pub notes: Vec<String>,
    pub evaluated_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
struct RawAclRule {
    raw: String,
    source_field: String,
    rule_name: Option<String>,
}

/// Evaluate a single Azure resource observation against private ranges, Known Networks,
/// and cached Microsoft Azure Service Tags.
pub fn evaluate_resource_network_acl(
    obs: &ResourceObservation,
    known_networks: &[KnownNetwork],
    ms_index: &ServiceTagIndex,
    cfg: &NetworkEvalConfig,
) -> NetworkExposureResult {
    let props = &obs.properties;
    let rtype_lower = obs.resource_type.to_ascii_lowercase();
    let mut notes = Vec::new();

    // Check if child ACL enrichment hit an RBAC or API error.
    if let Some(err) = props.get("_estatetrace_acl_error").and_then(|v| v.as_str()) {
        notes.push(format!("ACL read error: {err}"));
        return build_result(
            obs,
            NetworkAclVerdict::Unreadable,
            cfg,
            extract_public_network_access(props),
            None,
            None,
            vec![],
            vec![],
            vec![],
            vec![],
            notes,
        );
    }

    let pna = extract_public_network_access(props);
    if pna
        .as_deref()
        .map(|s| s.eq_ignore_ascii_case("disabled"))
        .unwrap_or(false)
    {
        return build_result(
            obs,
            NetworkAclVerdict::PublicDisabled,
            cfg,
            pna,
            None,
            None,
            vec![],
            vec![],
            vec![],
            vec![],
            notes,
        );
    }

    // Special case: standalone Public IP Address resource
    if rtype_lower == "microsoft.network/publicipaddresses" {
        let ip = props
            .get("ipAddress")
            .and_then(|v| v.as_str())
            .unwrap_or("unallocated")
            .to_string();
        let attached = props.get("ipConfiguration").is_some();
        let mut offending = Vec::new();
        if attached || ip != "unallocated" {
            offending.push(AclEntryResult {
                raw: ip,
                source_field: "properties.ipAddress".into(),
                rule_name: Some("public_ip".into()),
                matched_label: None,
            });
            notes.push("Public IP address exposes attached resource to the internet unless restricted by NSG/Firewall.".into());
            return build_result(
                obs,
                NetworkAclVerdict::UnrestrictedPublic,
                cfg,
                Some("Enabled".into()),
                Some("Allow".into()),
                None,
                offending,
                vec![],
                vec![],
                vec![],
                notes,
            );
        }
        return build_result(
            obs,
            NetworkAclVerdict::PublicDisabled,
            cfg,
            Some("Unallocated".into()),
            None,
            None,
            vec![],
            vec![],
            vec![],
            vec![],
            notes,
        );
    }

    let (default_action, bypass, raw_rules, has_acl_surface) = extract_acl_rules(props, &rtype_lower);

    // If defaultAction is explicitly Allow (and publicNetworkAccess is not Disabled), it is unrestricted.
    if default_action
        .as_deref()
        .map(|s| s.eq_ignore_ascii_case("allow"))
        .unwrap_or(false)
    {
        notes.push("defaultAction is Allow with public network access not disabled.".into());
        return build_result(
            obs,
            NetworkAclVerdict::UnrestrictedPublic,
            cfg,
            pna,
            default_action,
            bypass,
            vec![AclEntryResult {
                raw: "0.0.0.0/0 (defaultAction=Allow)".into(),
                source_field: "networkAcls.defaultAction".into(),
                rule_name: None,
                matched_label: None,
            }],
            vec![],
            vec![],
            vec![],
            notes,
        );
    }

    if !has_acl_surface && raw_rules.is_empty() {
        // Publicly exposable PaaS resource with publicNetworkAccess != Disabled and no ACL block present
        if pna
            .as_deref()
            .map(|s| s.eq_ignore_ascii_case("enabled"))
            .unwrap_or(false)
        {
            notes.push("publicNetworkAccess is Enabled and no restrictive IP ACL was observed.".into());
            return build_result(
                obs,
                NetworkAclVerdict::UnrestrictedPublic,
                cfg,
                pna,
                default_action,
                bypass,
                vec![AclEntryResult {
                    raw: "0.0.0.0/0 (no IP ACL)".into(),
                    source_field: "properties.publicNetworkAccess".into(),
                    rule_name: None,
                    matched_label: None,
                }],
                vec![],
                vec![],
                vec![],
                notes,
            );
        }
        notes.push("No network ACL properties present on observation.".into());
        return build_result(
            obs,
            NetworkAclVerdict::Unreadable,
            cfg,
            pna,
            default_action,
            bypass,
            vec![],
            vec![],
            vec![],
            vec![],
            notes,
        );
    }

    // Compile enabled Known Networks once for this resource evaluation.
    let compiled_known = compile_known_networks(known_networks);

    let mut offending = Vec::new();
    let mut known_matches = Vec::new();
    let mut ms_excluded = Vec::new();
    let mut private_matches = Vec::new();
    let mut saw_allow_azure_services = false;
    let mut saw_wildcard = false;

    let is_db = is_database_resource_type(&rtype_lower);
    let flag_azure_services = is_db || cfg.flag_allow_azure_services;

    // Check Cosmos DB / database networkAclBypass == "AzureServices"
    if is_db
        && props
            .get("networkAclBypass")
            .and_then(|v| v.as_str())
            .map(|s| s.eq_ignore_ascii_case("azureservices"))
            .unwrap_or(false)
    {
        notes.push("Database service has networkAclBypass=AzureServices (allows any Azure tenant).".into());
    }

    for rule in raw_rules {
        let trimmed = rule.raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        // Azure SQL / Postgres / MySQL / Cosmos / Synapse special rule: 0.0.0.0 ("Allow Azure services")
        if is_azure_allow_services_rule(trimmed) {
            saw_allow_azure_services = true;
            if flag_azure_services {
                offending.push(AclEntryResult {
                    raw: trimmed.to_string(),
                    source_field: rule.source_field,
                    rule_name: rule.rule_name,
                    matched_label: Some("AllowAzureServices (any Azure tenant)".into()),
                });
            } else {
                ms_excluded.push(AclEntryResult {
                    raw: trimmed.to_string(),
                    source_field: rule.source_field,
                    rule_name: rule.rule_name,
                    matched_label: Some("AllowAzureServices".into()),
                });
            }
            continue;
        }

        // Wildcard internet exposure
        if is_wildcard_public(trimmed) {
            saw_wildcard = true;
            offending.push(AclEntryResult {
                raw: trimmed.to_string(),
                source_field: rule.source_field,
                rule_name: rule.rule_name,
                matched_label: None,
            });
            continue;
        }

        // Service tag names in NSG / App Service rules (e.g., "VirtualNetwork", "AzureLoadBalancer", "AzureMonitor")
        if is_internal_azure_tag(trimmed) {
            private_matches.push(AclEntryResult {
                raw: trimmed.to_string(),
                source_field: rule.source_field,
                rule_name: rule.rule_name,
                matched_label: Some(format!("AzureTag:{trimmed}")),
            });
            continue;
        }
        if is_microsoft_service_tag_name(trimmed) {
            ms_excluded.push(AclEntryResult {
                raw: trimmed.to_string(),
                source_field: rule.source_field,
                rule_name: rule.rule_name,
                matched_label: Some(format!("ServiceTag:{trimmed}")),
            });
            continue;
        }

        // Parse single IP, CIDR, or start-end IP range into one or more IpNets.
        let Some(nets) = parse_ip_or_range(trimmed) else {
            offending.push(AclEntryResult {
                raw: trimmed.to_string(),
                source_field: rule.source_field,
                rule_name: rule.rule_name,
                matched_label: Some("unrecognized_address".into()),
            });
            continue;
        };

        // Classify: all constituent subnets must be covered by private, known, or Microsoft IPs.
        let mut all_private = true;
        let mut matched_known_name: Option<String> = None;
        let mut matched_ms_tag: Option<String> = None;
        let mut has_unapproved_public = false;

        for net in &nets {
            if is_private_net(net) {
                continue;
            }
            all_private = false;
            if let Some(name) = find_known_network(net, &compiled_known) {
                matched_known_name.get_or_insert_with(|| name.to_string());
                continue;
            }
            if let Some(tag) = ms_index.find_covering_tag(net) {
                matched_ms_tag.get_or_insert_with(|| tag.to_string());
                continue;
            }
            has_unapproved_public = true;
            break;
        }

        if has_unapproved_public {
            offending.push(AclEntryResult {
                raw: trimmed.to_string(),
                source_field: rule.source_field,
                rule_name: rule.rule_name,
                matched_label: None,
            });
        } else if all_private {
            private_matches.push(AclEntryResult {
                raw: trimmed.to_string(),
                source_field: rule.source_field,
                rule_name: rule.rule_name,
                matched_label: Some("RFC1918/Private".into()),
            });
        } else if let Some(kname) = matched_known_name {
            known_matches.push(AclEntryResult {
                raw: trimmed.to_string(),
                source_field: rule.source_field,
                rule_name: rule.rule_name,
                matched_label: Some(kname),
            });
        } else if let Some(tag) = matched_ms_tag {
            ms_excluded.push(AclEntryResult {
                raw: trimmed.to_string(),
                source_field: rule.source_field,
                rule_name: rule.rule_name,
                matched_label: Some(tag),
            });
        }
    }

    // Also flag database services with networkAclBypass=AzureServices even if ipRules are otherwise internal.
    if is_db
        && props
            .get("networkAclBypass")
            .and_then(|v| v.as_str())
            .map(|s| s.eq_ignore_ascii_case("azureservices"))
            .unwrap_or(false)
        && !saw_allow_azure_services
    {
        saw_allow_azure_services = true;
        offending.push(AclEntryResult {
            raw: "networkAclBypass=AzureServices".into(),
            source_field: "properties.networkAclBypass".into(),
            rule_name: Some("AllowAzureServices".into()),
            matched_label: Some("AllowAzureServices (any Azure tenant)".into()),
        });
    }

    if ms_index.is_empty() && !offending.is_empty() {
        notes.push("Microsoft Service Tags cache is empty; refresh Service Tags to exclude Microsoft IPs.".into());
    }
    if saw_allow_azure_services {
        notes.push("Allow Azure Services permits connections from any Azure subscription/tenant.".into());
    }

    let effective_cfg = if is_db {
        NetworkEvalConfig {
            flag_allow_azure_services: true,
        }
    } else {
        cfg.clone()
    };

    let verdict = if saw_wildcard {
        NetworkAclVerdict::UnrestrictedPublic
    } else if !offending.is_empty() {
        if saw_allow_azure_services
            && offending.iter().all(|e| {
                is_azure_allow_services_rule(&e.raw) || e.raw == "networkAclBypass=AzureServices"
            })
        {
            NetworkAclVerdict::AllowAzureServices
        } else {
            NetworkAclVerdict::PublicIpAllowed
        }
    } else if !ms_excluded.is_empty() && private_matches.is_empty() && known_matches.is_empty() {
        NetworkAclVerdict::MicrosoftOnly
    } else {
        NetworkAclVerdict::InternalOnly
    };

    build_result(
        obs,
        verdict,
        &effective_cfg,
        pna,
        default_action,
        bypass,
        offending,
        known_matches,
        ms_excluded,
        private_matches,
        notes,
    )
}

#[allow(clippy::too_many_arguments)]
fn build_result(
    obs: &ResourceObservation,
    verdict: NetworkAclVerdict,
    cfg: &NetworkEvalConfig,
    public_network_access: Option<String>,
    default_action: Option<String>,
    bypass: Option<String>,
    offending_entries: Vec<AclEntryResult>,
    known_network_matches: Vec<AclEntryResult>,
    microsoft_excluded: Vec<AclEntryResult>,
    private_matches: Vec<AclEntryResult>,
    notes: Vec<String>,
) -> NetworkExposureResult {
    let outcome = verdict.outcome(cfg);
    NetworkExposureResult {
        resource_id: obs.resource_id.0.clone(),
        subscription_id: obs.subscription_id.0.clone(),
        tenant_id: obs.tenant_id.0.clone(),
        resource_type: obs.resource_type.clone(),
        name: obs.name.clone(),
        resource_group: obs.resource_group.clone(),
        location: obs.location.clone(),
        verdict,
        outcome,
        public_network_access,
        default_action,
        bypass,
        offending_entries,
        known_network_matches,
        microsoft_excluded,
        private_matches,
        notes,
        evaluated_at: Utc::now(),
    }
}

fn extract_public_network_access(props: &Value) -> Option<String> {
    props
        .get("publicNetworkAccess")
        .or_else(|| props.pointer("/networkAcls/publicNetworkAccess"))
        .or_else(|| props.pointer("/networkRuleSet/publicNetworkAccess"))
        .or_else(|| props.pointer("/_estatetrace_child_acls/publicNetworkAccess"))
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
}

fn extract_acl_rules(
    props: &Value,
    rtype_lower: &str,
) -> (Option<String>, Option<String>, Vec<RawAclRule>, bool) {
    let mut default_action: Option<String> = None;
    let mut bypass: Option<String> = None;
    let mut rules = Vec::new();
    let mut has_surface = false;

    // 1. Standard networkAcls / networkRuleSet (Storage, Key Vault, Cognitive Services, ACR, ServiceBus, EventHub)
    for ptr in [
        "/networkAcls",
        "/networkRuleSet",
        "/_estatetrace_child_acls/networkRuleSet",
    ] {
        if let Some(acls) = props.pointer(ptr).and_then(|v| v.as_object()) {
            has_surface = true;
            if default_action.is_none() {
                default_action = acls
                    .get("defaultAction")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string());
            }
            if bypass.is_none() {
                bypass = acls
                    .get("bypass")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string());
            }
            if let Some(ip_rules) = acls.get("ipRules").and_then(|v| v.as_array()) {
                for r in ip_rules {
                    let action = r
                        .get("action")
                        .and_then(|v| v.as_str())
                        .unwrap_or("Allow");
                    if action.eq_ignore_ascii_case("deny") {
                        continue;
                    }
                    let val = r
                        .get("value")
                        .or_else(|| r.get("ipMask"))
                        .or_else(|| r.get("ipAddressOrRange"))
                        .and_then(|v| v.as_str());
                    if let Some(v) = val {
                        rules.push(RawAclRule {
                            raw: v.to_string(),
                            source_field: format!("{ptr}/ipRules"),
                            rule_name: r.get("name").and_then(|v| v.as_str()).map(|s| s.to_string()),
                        });
                    }
                }
            }
        }
    }

    // 2. Top-level ipRules (Cosmos DB, AI Search)
    if let Some(ip_rules) = props.get("ipRules").and_then(|v| v.as_array()) {
        has_surface = true;
        if default_action.is_none() {
            default_action = Some(if ip_rules.is_empty() {
                "Allow".into()
            } else {
                "Deny".into()
            });
        }
        for r in ip_rules {
            let val = r
                .get("ipAddressOrRange")
                .or_else(|| r.get("value"))
                .and_then(|v| v.as_str());
            if let Some(v) = val {
                rules.push(RawAclRule {
                    raw: v.to_string(),
                    source_field: "properties.ipRules".into(),
                    rule_name: None,
                });
            }
        }
    }

    // 3. App Service / Function App ipSecurityRestrictions (prefer enriched child config/web over ARG siteConfig)
    let mut app_service_surface = false;
    let mut app_service_has_rules = false;
    for ptr in [
        "/_estatetrace_child_acls/ipSecurityRestrictions",
        "/siteConfig/ipSecurityRestrictions",
    ] {
        if let Some(arr) = props.pointer(ptr).and_then(|v| v.as_array()) {
            has_surface = true;
            app_service_surface = true;
            if !arr.is_empty() {
                app_service_has_rules = true;
            }
            if default_action.is_none() {
                let da = props
                    .pointer("/_estatetrace_child_acls/ipSecurityRestrictionsDefaultAction")
                    .or_else(|| props.pointer("/siteConfig/ipSecurityRestrictionsDefaultAction"))
                    .and_then(|v| v.as_str());
                if let Some(d) = da {
                    default_action = Some(d.to_string());
                }
            }
            for r in arr {
                let action = r
                    .get("action")
                    .and_then(|v| v.as_str())
                    .unwrap_or("Allow");
                if !action.eq_ignore_ascii_case("allow") {
                    continue;
                }
                let name = r.get("name").and_then(|v| v.as_str()).map(|s| s.to_string());
                // Skip built-in "Deny all" catch-all
                if name
                    .as_deref()
                    .map(|n| n.eq_ignore_ascii_case("Deny all"))
                    .unwrap_or(false)
                {
                    continue;
                }
                if let Some(ip) = r.get("ipAddress").and_then(|v| v.as_str()) {
                    if !ip.eq_ignore_ascii_case("Any") {
                        rules.push(RawAclRule {
                            raw: ip.to_string(),
                            source_field: ptr.to_string(),
                            rule_name: name,
                        });
                    } else {
                        rules.push(RawAclRule {
                            raw: "0.0.0.0/0".into(),
                            source_field: ptr.to_string(),
                            rule_name: name,
                        });
                    }
                }
            }
        }
    }
    if app_service_surface && default_action.is_none() {
        // App Service defaults to Allow when no restrictions and no explicit defaultAction are set.
        default_action = Some(if app_service_has_rules {
            "Deny".into()
        } else {
            "Allow".into()
        });
    }

    // 4. Child firewall rules (Azure SQL, PostgreSQL, MySQL, Redis)
    if let Some(fw_rules) = props
        .pointer("/_estatetrace_child_acls/firewallRules")
        .and_then(|v| v.as_array())
    {
        has_surface = true;
        if default_action.is_none() {
            default_action = Some("Deny".into());
        }
        for r in fw_rules {
            let start = r
                .get("startIpAddress")
                .or_else(|| r.pointer("/properties/startIpAddress"))
                .and_then(|v| v.as_str());
            let end = r
                .get("endIpAddress")
                .or_else(|| r.pointer("/properties/endIpAddress"))
                .and_then(|v| v.as_str());
            let name = r.get("name").and_then(|v| v.as_str()).map(|s| s.to_string());
            if let (Some(s), Some(e)) = (start, end) {
                let raw = if s == e {
                    s.to_string()
                } else {
                    format!("{s}-{e}")
                };
                rules.push(RawAclRule {
                    raw,
                    source_field: "firewallRules".into(),
                    rule_name: name,
                });
            }
        }
    }

    // 5. Network Security Group inbound Allow rules
    if rtype_lower == "microsoft.network/networksecuritygroups" {
        if let Some(sec_rules) = props.get("securityRules").and_then(|v| v.as_array()) {
            has_surface = true;
            if default_action.is_none() {
                default_action = Some("Deny".into());
            }
            for r in sec_rules {
                let p = r.get("properties").unwrap_or(r);
                let dir = p.get("direction").and_then(|v| v.as_str()).unwrap_or("");
                let access = p.get("access").and_then(|v| v.as_str()).unwrap_or("");
                if !dir.eq_ignore_ascii_case("inbound") || !access.eq_ignore_ascii_case("allow") {
                    continue;
                }
                let name = r.get("name").and_then(|v| v.as_str()).map(|s| s.to_string());
                if let Some(prefix) = p.get("sourceAddressPrefix").and_then(|v| v.as_str()) {
                    if !prefix.is_empty() {
                        rules.push(RawAclRule {
                            raw: prefix.to_string(),
                            source_field: "securityRules.sourceAddressPrefix".into(),
                            rule_name: name.clone(),
                        });
                    }
                }
                if let Some(prefixes) = p.get("sourceAddressPrefixes").and_then(|v| v.as_array()) {
                    for pref in prefixes.iter().filter_map(|v| v.as_str()) {
                        rules.push(RawAclRule {
                            raw: pref.to_string(),
                            source_field: "securityRules.sourceAddressPrefixes".into(),
                            rule_name: name.clone(),
                        });
                    }
                }
            }
        }
    }

    (default_action, bypass, rules, has_surface)
}

fn compile_known_networks(known: &[KnownNetwork]) -> Vec<(IpNet, String)> {
    let mut out = Vec::new();
    for kn in known.iter().filter(|k| k.enabled) {
        for raw in &kn.cidrs {
            if let Some(nets) = parse_ip_or_range(raw.trim()) {
                for n in nets {
                    out.push((n, kn.name.clone()));
                }
            }
        }
    }
    out
}

fn find_known_network<'a>(net: &IpNet, compiled: &'a [(IpNet, String)]) -> Option<&'a str> {
    compiled
        .iter()
        .find(|(allowed, _)| match (allowed, net) {
            (IpNet::V4(a), IpNet::V4(b)) => a.contains(b),
            (IpNet::V6(a), IpNet::V6(b)) => a.contains(b),
            _ => false,
        })
        .map(|(_, name)| name.as_str())
}

fn is_azure_allow_services_rule(s: &str) -> bool {
    s == "0.0.0.0" || s == "0.0.0.0-0.0.0.0"
}

fn is_wildcard_public(s: &str) -> bool {
    matches!(
        s.to_ascii_lowercase().as_str(),
        "*" | "any" | "internet" | "0.0.0.0/0" | "::/0" | "0.0.0.0-255.255.255.255"
    )
}

fn is_internal_azure_tag(s: &str) -> bool {
    matches!(
        s.to_ascii_lowercase().as_str(),
        "virtualnetwork" | "azureloadbalancer" | "gatewaymanager"
    )
}

fn is_microsoft_service_tag_name(s: &str) -> bool {
    let l = s.to_ascii_lowercase();
    l.starts_with("azure")
        || l.starts_with("storage")
        || l.starts_with("sql")
        || l.starts_with("keyvault")
        || l.starts_with("eventhub")
        || l.starts_with("servicebus")
        || l.starts_with("appservice")
        || l.starts_with("powerbi")
        || l.starts_with("dynamics365")
        || l.starts_with("microsoft")
}

/// Parse a single IP, a CIDR block, or a `start-end` IPv4 range into covering `IpNet`s.
pub fn parse_ip_or_range(s: &str) -> Option<Vec<IpNet>> {
    let trimmed = s.trim();
    if let Ok(net) = trimmed.parse::<IpNet>() {
        return Some(vec![net]);
    }
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Some(vec![IpNet::from(ip)]);
    }
    if let Some((start_s, end_s)) = trimmed.split_once('-') {
        let start: Ipv4Addr = start_s.trim().parse().ok()?;
        let end: Ipv4Addr = end_s.trim().parse().ok()?;
        if start > end {
            return None;
        }
        return Some(ipv4_range_to_nets(start, end));
    }
    None
}

fn ipv4_range_to_nets(start: Ipv4Addr, end: Ipv4Addr) -> Vec<IpNet> {
    let mut cur = u32::from(start);
    let end_u = u32::from(end);
    let mut out = Vec::new();
    while cur <= end_u {
        let max_trailing = cur.trailing_zeros();
        let remaining = (end_u - cur) as u64 + 1;
        let max_size_bits = 63 - remaining.leading_zeros();
        let host_bits = max_trailing.min(max_size_bits).min(32);
        let prefix = (32 - host_bits) as u8;
        if let Ok(net) = Ipv4Net::new(Ipv4Addr::from(cur), prefix) {
            out.push(IpNet::V4(net));
        }
        let step = 1u64 << host_bits;
        if (cur as u64) + step > u32::MAX as u64 {
            break;
        }
        cur = ((cur as u64) + step) as u32;
    }
    out
}

fn is_private_net(net: &IpNet) -> bool {
    match net {
        IpNet::V4(n) => {
            let private_ranges = [
                Ipv4Net::new(Ipv4Addr::new(10, 0, 0, 0), 8).unwrap(),
                Ipv4Net::new(Ipv4Addr::new(172, 16, 0, 0), 12).unwrap(),
                Ipv4Net::new(Ipv4Addr::new(192, 168, 0, 0), 16).unwrap(),
                Ipv4Net::new(Ipv4Addr::new(100, 64, 0, 0), 10).unwrap(), // RFC 6598 CGNAT
                Ipv4Net::new(Ipv4Addr::new(127, 0, 0, 0), 8).unwrap(),
                Ipv4Net::new(Ipv4Addr::new(169, 254, 0, 0), 16).unwrap(),
            ];
            private_ranges.iter().any(|r| r.contains(n))
        }
        IpNet::V6(n) => {
            let private_ranges = [
                Ipv6Net::new(Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0), 7).unwrap(),
                Ipv6Net::new(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0), 10).unwrap(),
                Ipv6Net::new(Ipv6Addr::LOCALHOST, 128).unwrap(),
            ];
            private_ranges.iter().any(|r| r.contains(n))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Provider, ResourceId, SubscriptionId, TenantId};
    use serde_json::json;

    fn sample_obs(rtype: &str, properties: Value) -> ResourceObservation {
        ResourceObservation {
            id: "obs-1".into(),
            provider: Provider::Azure,
            resource_id: ResourceId::new("/subscriptions/sub-1/resourceGroups/rg/providers/test/res1"),
            tenant_id: TenantId::new("t-1"),
            subscription_id: SubscriptionId::new("sub-1"),
            resource_type: rtype.into(),
            name: "res1".into(),
            location: Some("eastus".into()),
            resource_group: Some("rg".into()),
            tags: json!({}),
            properties,
            scan_id: "scan-1".into(),
            observation_time: Utc::now(),
            evidence_available: true,
            lifecycle_epoch: 1,
            arm_meta: json!({}),
        }
    }

    fn ms_index() -> ServiceTagIndex {
        ServiceTagIndex::from_catalog(&ServiceTagCatalog {
            refreshed_at: Some(Utc::now()),
            source: "test".into(),
            tags: vec![ServiceTagEntry {
                name: "AzureMonitor".into(),
                prefixes: vec!["52.168.0.0/16".into()],
            }],
        })
    }

    fn known_corp() -> Vec<KnownNetwork> {
        vec![KnownNetwork {
            id: "kn-1".into(),
            name: "Corp HQ Egress".into(),
            cidrs: vec!["198.51.100.0/24".into()],
            kind: "internal".into(),
            owner: Some("NetSec".into()),
            notes: Some("Approved corporate NAT".into()),
            enabled: true,
            created_at: Utc::now(),
            updated_at: Utc::now(),
        }]
    }

    #[test]
    fn public_disabled_passes() {
        let obs = sample_obs(
            "Microsoft.Storage/storageAccounts",
            json!({ "publicNetworkAccess": "Disabled" }),
        );
        let res = evaluate_resource_network_acl(&obs, &[], &ms_index(), &NetworkEvalConfig::default());
        assert_eq!(res.verdict, NetworkAclVerdict::PublicDisabled);
        assert_eq!(res.outcome, EvalOutcome::Pass);
    }

    #[test]
    fn default_allow_fails_unrestricted() {
        let obs = sample_obs(
            "Microsoft.Storage/storageAccounts",
            json!({
                "publicNetworkAccess": "Enabled",
                "networkAcls": { "defaultAction": "Allow", "ipRules": [] }
            }),
        );
        let res = evaluate_resource_network_acl(&obs, &[], &ms_index(), &NetworkEvalConfig::default());
        assert_eq!(res.verdict, NetworkAclVerdict::UnrestrictedPublic);
        assert_eq!(res.outcome, EvalOutcome::Fail);
    }

    #[test]
    fn known_network_and_microsoft_ips_pass() {
        let obs = sample_obs(
            "Microsoft.KeyVault/vaults",
            json!({
                "publicNetworkAccess": "Enabled",
                "networkAcls": {
                    "defaultAction": "Deny",
                    "ipRules": [
                        { "value": "198.51.100.42/32" },
                        { "value": "52.168.10.5/32" },
                        { "value": "10.20.0.0/16" }
                    ]
                }
            }),
        );
        let res = evaluate_resource_network_acl(
            &obs,
            &known_corp(),
            &ms_index(),
            &NetworkEvalConfig::default(),
        );
        assert_eq!(res.verdict, NetworkAclVerdict::InternalOnly);
        assert_eq!(res.outcome, EvalOutcome::Pass);
        assert_eq!(res.known_network_matches.len(), 1);
        assert_eq!(
            res.known_network_matches[0].matched_label.as_deref(),
            Some("Corp HQ Egress")
        );
        assert_eq!(res.microsoft_excluded.len(), 1);
        assert_eq!(
            res.microsoft_excluded[0].matched_label.as_deref(),
            Some("AzureMonitor")
        );
        assert_eq!(res.private_matches.len(), 1);
        assert!(res.offending_entries.is_empty());
    }

    #[test]
    fn unknown_public_ip_fails() {
        let obs = sample_obs(
            "Microsoft.Storage/storageAccounts",
            json!({
                "publicNetworkAccess": "Enabled",
                "networkAcls": {
                    "defaultAction": "Deny",
                    "ipRules": [
                        { "value": "198.51.100.10/32" },
                        { "value": "8.8.8.8/32" }
                    ]
                }
            }),
        );
        let res = evaluate_resource_network_acl(
            &obs,
            &known_corp(),
            &ms_index(),
            &NetworkEvalConfig::default(),
        );
        assert_eq!(res.verdict, NetworkAclVerdict::PublicIpAllowed);
        assert_eq!(res.outcome, EvalOutcome::Fail);
        assert_eq!(res.offending_entries.len(), 1);
        assert_eq!(res.offending_entries[0].raw, "8.8.8.8/32");
    }

    #[test]
    fn database_services_always_flag_allow_azure_services() {
        let sql_obs = sample_obs(
            "Microsoft.Sql/servers",
            json!({
                "publicNetworkAccess": "Enabled",
                "_estatetrace_child_acls": {
                    "firewallRules": [
                        { "name": "AllowAllWindowsAzureIps", "startIpAddress": "0.0.0.0", "endIpAddress": "0.0.0.0" }
                    ]
                }
            }),
        );
        // Even with flag_allow_azure_services=false, database services must still fail.
        let res = evaluate_resource_network_acl(
            &sql_obs,
            &[],
            &ms_index(),
            &NetworkEvalConfig { flag_allow_azure_services: false },
        );
        assert_eq!(res.verdict, NetworkAclVerdict::AllowAzureServices);
        assert_eq!(res.outcome, EvalOutcome::Fail);

        // Cosmos DB with networkAclBypass=AzureServices must also fail.
        let cosmos_obs = sample_obs(
            "Microsoft.DocumentDB/databaseAccounts",
            json!({
                "publicNetworkAccess": "Enabled",
                "networkAclBypass": "AzureServices",
                "ipRules": [{ "ipAddressOrRange": "198.51.100.10" }]
            }),
        );
        let cosmos_res = evaluate_resource_network_acl(
            &cosmos_obs,
            &known_corp(),
            &ms_index(),
            &NetworkEvalConfig::default(),
        );
        assert_eq!(cosmos_res.verdict, NetworkAclVerdict::AllowAzureServices);
        assert_eq!(cosmos_res.outcome, EvalOutcome::Fail);
    }

    #[test]
    fn dev_vs_and_payg_subscriptions_detected() {
        let mk = |name: &str, quota: Option<&str>| SubscriptionInfo {
            id: SubscriptionId::new("sub-x"),
            tenant_id: TenantId::new("t-1"),
            name: name.into(),
            state: "Enabled".into(),
            quota_id: quota.map(|s| s.into()),
            tags: json!({}),
            access_issue: None,
            last_refresh: None,
            metadata_read: true,
        };
        assert!(is_dev_or_payg_subscription(&mk("Visual Studio Enterprise", None)));
        assert!(is_dev_or_payg_subscription(&mk("Corp Developer Sandbox", None)));
        assert!(is_dev_or_payg_subscription(&mk("Team Sub", Some("PayAsYouGo_2014-09-01"))));
        assert!(is_dev_or_payg_subscription(&mk("Dev/Test Workload", Some("EnterpriseDevTest_2014-09-01"))));
        assert!(!is_dev_or_payg_subscription(&mk("Prod Core Platform", Some("EnterpriseAgreement_2014-09-01"))));
    }

    #[test]
    fn empty_app_service_restrictions_fail_unrestricted() {
        let obs = sample_obs(
            "Microsoft.Web/sites",
            json!({
                "publicNetworkAccess": "Enabled",
                "_estatetrace_child_acls": {
                    "ipSecurityRestrictions": []
                }
            }),
        );
        let res = evaluate_resource_network_acl(
            &obs,
            &known_corp(),
            &ms_index(),
            &NetworkEvalConfig::default(),
        );
        assert_eq!(res.verdict, NetworkAclVerdict::UnrestrictedPublic);
        assert_eq!(res.outcome, EvalOutcome::Fail);
    }

    #[test]
    fn sql_ip_range_checked_against_known_network() {
        let obs = sample_obs(
            "Microsoft.Sql/servers",
            json!({
                "publicNetworkAccess": "Enabled",
                "_estatetrace_child_acls": {
                    "firewallRules": [
                        { "name": "corp-range", "startIpAddress": "198.51.100.10", "endIpAddress": "198.51.100.20" }
                    ]
                }
            }),
        );
        let res = evaluate_resource_network_acl(
            &obs,
            &known_corp(),
            &ms_index(),
            &NetworkEvalConfig::default(),
        );
        assert_eq!(res.verdict, NetworkAclVerdict::InternalOnly);
        assert_eq!(res.outcome, EvalOutcome::Pass);
    }
}
