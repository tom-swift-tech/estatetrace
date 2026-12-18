//! Manager views of the estate: data freshness, the resource explorer with facets, the
//! violation list, and the Excel export. Every read is limited to tracked subscriptions,
//! matched case-insensitively (invariant 13).
//!
//! Risk rule (also stated in the UI, keep the two in step):
//! - A violation is an open `fail` finding whose triage is actionable: not covered by an
//!   active exception, not inside its grace period.
//! - A resource's risk is the highest severity among its security-lane violations.
//!   Hygiene-lane violations are counted but do not raise risk.
//! - `none` means the resource was evaluated (a pass or fail finding, or a network result)
//!   and has no security violation. `not_assessed` means nothing evaluated it, which is not
//!   the same as clean.
//! - Public network exposure (a failing network-exposure result) is a separate flag.

use crate::api::{in_scope, require_session, ClassCtx};
use crate::state::AppState;
use crate::xlsx::{self, Cell, Sheet};
use axum::extract::{Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::Json;
use chrono::{DateTime, Utc};
use estatetrace_core::*;
use estatetrace_db as db;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap};

const DEFAULT_PAGE_SIZE: u32 = 50;
const MAX_PAGE_SIZE: u32 = 500;
const MAX_TAG_KEYS: usize = 40;
const MAX_TAG_VALUES: usize = 15;
const RESOURCE_GRAPH: &str = "azure_resource_graph";
const NETWORK_EXPOSURE: &str = "azure_network_exposure";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Risk {
    NotAssessed,
    None,
    Low,
    Medium,
    High,
    Critical,
}

impl Risk {
    fn as_str(self) -> &'static str {
        match self {
            Risk::NotAssessed => "not_assessed",
            Risk::None => "none",
            Risk::Low => "low",
            Risk::Medium => "medium",
            Risk::High => "high",
            Risk::Critical => "critical",
        }
    }

    fn from_severity(s: &Severity) -> Self {
        match s {
            Severity::Low => Risk::Low,
            Severity::Medium => Risk::Medium,
            Severity::High => Risk::High,
            Severity::Critical => Risk::Critical,
        }
    }

    /// Display label used in the export.
    fn label(self) -> &'static str {
        match self {
            Risk::NotAssessed => "Not assessed",
            Risk::None => "None found",
            Risk::Low => "Low",
            Risk::Medium => "Medium",
            Risk::High => "High",
            Risk::Critical => "Critical",
        }
    }
}

const RISKS: [Risk; 6] = [
    Risk::Critical,
    Risk::High,
    Risk::Medium,
    Risk::Low,
    Risk::None,
    Risk::NotAssessed,
];

fn severity_rank(s: &Severity) -> u8 {
    match s {
        Severity::Low => 1,
        Severity::Medium => 2,
        Severity::High => 3,
        Severity::Critical => 4,
    }
}

#[derive(Debug, Clone, Copy, Default, Serialize)]
pub(crate) struct SevCounts {
    pub critical: u64,
    pub high: u64,
    pub medium: u64,
    pub low: u64,
}

impl SevCounts {
    fn add(&mut self, s: &Severity, n: u64) {
        match s {
            Severity::Critical => self.critical += n,
            Severity::High => self.high += n,
            Severity::Medium => self.medium += n,
            Severity::Low => self.low += n,
        }
    }
    fn merge(&mut self, o: &SevCounts) {
        self.critical += o.critical;
        self.high += o.high;
        self.medium += o.medium;
        self.low += o.low;
    }
    fn total(&self) -> u64 {
        self.critical + self.high + self.medium + self.low
    }
}

/// One resource as the estate views show it (no `properties`).
#[derive(Debug, Clone, Serialize)]
pub(crate) struct EstateRow {
    pub resource_id: String,
    pub name: String,
    pub resource_type: String,
    pub subscription_id: String,
    pub subscription_name: String,
    pub resource_group: Option<String>,
    pub location: Option<String>,
    pub environment: String,
    pub tags: BTreeMap<String, String>,
    pub last_seen: DateTime<Utc>,
    pub risk: Risk,
    /// Security-lane violations by severity.
    pub violations: SevCounts,
    pub hygiene_violations: u64,
    pub excepted: u64,
    pub in_grace: u64,
    pub unknown: u64,
    /// Network-exposure verdict when the network check failed (publicly reachable).
    pub exposure: Option<String>,
    #[serde(skip)]
    evaluated: u64,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct Violation {
    pub resource_id: String,
    pub name: String,
    pub resource_type: String,
    pub subscription_id: String,
    pub subscription_name: String,
    pub resource_group: Option<String>,
    pub environment: String,
    pub control_id: String,
    pub pack_id: String,
    pub severity: Severity,
    pub lane: String,
    pub opened_at: DateTime<Utc>,
    pub age_days: i64,
    pub detail: String,
    #[serde(skip)]
    row: usize,
}

pub(crate) struct Estate {
    pub as_of: DateTime<Utc>,
    pub last_scan_at: Option<DateTime<Utc>>,
    pub rows: Vec<EstateRow>,
    pub violations: Vec<Violation>,
    /// Failing network-exposure results on tracked resources, `subscription_name` filled.
    pub exposure: Vec<NetworkExposureResult>,
    /// Lower-cased subscription id -> (display name, resource-graph last success).
    pub subscriptions: BTreeMap<String, (String, Option<DateTime<Utc>>)>,
}

fn tag_string(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Null => String::new(),
        other => other.to_string(),
    }
}

pub(crate) async fn load_estate(state: &AppState) -> anyhow::Result<Estate> {
    let pool = &state.pool;
    let now = Utc::now();
    let tracked = db::tracked_subscription_ids(pool).await?;
    let coverage: HashMap<String, Option<DateTime<Utc>>> = db::list_coverage(pool)
        .await?
        .into_iter()
        .filter(|c| c.source == RESOURCE_GRAPH)
        .map(|c| (c.subscription_id.as_str().to_ascii_lowercase(), c.last_success))
        .collect();
    let names: HashMap<String, String> = db::list_subscriptions(pool)
        .await?
        .into_iter()
        .map(|s| (s.id.as_str().to_ascii_lowercase(), s.name))
        .collect();
    let subscriptions: BTreeMap<String, (String, Option<DateTime<Utc>>)> = tracked
        .iter()
        .map(|id| {
            let key = id.to_ascii_lowercase();
            let name = names.get(&key).cloned().unwrap_or_else(|| id.clone());
            let last = coverage.get(&key).copied().flatten();
            (key, (name, last))
        })
        .collect();
    let sub_name = |id: &str| -> String {
        subscriptions
            .get(&id.to_ascii_lowercase())
            .map(|(n, _)| n.clone())
            .unwrap_or_else(|| id.to_string())
    };

    let ctx = ClassCtx::load(state).await;
    let mut rows: Vec<EstateRow> = db::list_latest_resources_slim(pool)
        .await?
        .into_iter()
        .filter(|r| in_scope(&tracked, r.subscription_id.as_str()))
        .map(|r| {
            let environment = ctx.classify(&r).environment.as_str().to_string();
            let tags = r
                .tags
                .as_object()
                .map(|m| m.iter().map(|(k, v)| (k.clone(), tag_string(v))).collect())
                .unwrap_or_default();
            EstateRow {
                subscription_name: sub_name(r.subscription_id.as_str()),
                resource_id: r.resource_id.0,
                name: r.name,
                resource_type: r.resource_type,
                subscription_id: r.subscription_id.0,
                resource_group: r.resource_group,
                location: r.location,
                environment,
                tags,
                last_seen: r.observation_time,
                risk: Risk::NotAssessed,
                violations: SevCounts::default(),
                hygiene_violations: 0,
                excepted: 0,
                in_grace: 0,
                unknown: 0,
                exposure: None,
                evaluated: 0,
            }
        })
        .collect();
    let index: HashMap<String, usize> = rows
        .iter()
        .enumerate()
        .map(|(i, r)| (r.resource_id.to_ascii_lowercase(), i))
        .collect();

    let open = db::list_open_findings(
        pool,
        &FindingQuery {
            subscriptions: Some(tracked.clone()),
            ..Default::default()
        },
    )
    .await?;
    let exceptions = db::list_exceptions(pool, None, None).await?;
    let mut violations = Vec::new();
    for f in &open {
        let Some(&i) = index.get(&f.resource_id.as_str().to_ascii_lowercase()) else {
            continue;
        };
        let row = &mut rows[i];
        match f.outcome {
            EvalOutcome::Pass => row.evaluated += 1,
            EvalOutcome::Unknown => row.unknown += 1,
            EvalOutcome::Inapplicable => {}
            EvalOutcome::Fail => {
                row.evaluated += 1;
                match triage_interval(f, &exceptions, now).state {
                    TriageState::Actionable => {
                        let lane = f
                            .evidence
                            .get("lane")
                            .and_then(Value::as_str)
                            .unwrap_or("security")
                            .to_string();
                        if lane == "security" {
                            row.violations.add(&f.severity, 1);
                        } else {
                            row.hygiene_violations += 1;
                        }
                        violations.push(Violation {
                            resource_id: row.resource_id.clone(),
                            name: row.name.clone(),
                            resource_type: row.resource_type.clone(),
                            subscription_id: row.subscription_id.clone(),
                            subscription_name: row.subscription_name.clone(),
                            resource_group: row.resource_group.clone(),
                            // The resource's current classification, not the one stored on the
                            // finding: the environment filter, the column and "in prod" counts
                            // must agree with the Estate page.
                            environment: row.environment.clone(),
                            control_id: f.control_id.clone(),
                            pack_id: f.pack_id.clone(),
                            severity: f.severity.clone(),
                            lane,
                            opened_at: f.opened_at,
                            age_days: (now - f.opened_at).num_days().max(0),
                            detail: f.detail.clone(),
                            row: i,
                        });
                    }
                    TriageState::Excepted => row.excepted += 1,
                    TriageState::AwaitingGrace => row.in_grace += 1,
                    _ => {}
                }
            }
        }
    }

    // The network scan is tenant-wide; only tracked resources reach these views.
    let mut exposure = Vec::new();
    for mut n in db::list_network_exposure_findings(pool).await? {
        if !in_scope(&tracked, &n.subscription_id) {
            continue;
        }
        let Some(&i) = index.get(&n.resource_id.to_ascii_lowercase()) else {
            continue;
        };
        match n.outcome {
            EvalOutcome::Pass => rows[i].evaluated += 1,
            EvalOutcome::Fail => {
                rows[i].evaluated += 1;
                rows[i].exposure = Some(n.verdict.as_str().to_string());
                n.subscription_name = Some(rows[i].subscription_name.clone());
                exposure.push(n);
            }
            _ => {}
        }
    }

    for row in &mut rows {
        let worst = [
            (row.violations.critical, Severity::Critical),
            (row.violations.high, Severity::High),
            (row.violations.medium, Severity::Medium),
            (row.violations.low, Severity::Low),
        ]
        .into_iter()
        .find(|(n, _)| *n > 0)
        .map(|(_, s)| s);
        row.risk = match worst {
            Some(s) => Risk::from_severity(&s),
            None if row.evaluated > 0 => Risk::None,
            None => Risk::NotAssessed,
        };
    }

    Ok(Estate {
        as_of: now,
        last_scan_at: db::last_finished_scan_started_at(pool).await?,
        rows,
        violations,
        exposure,
        subscriptions,
    })
}

// ---- filters -----------------------------------------------------------------------------

#[derive(Debug, Clone, Default, Deserialize)]
pub(crate) struct EstateQuery {
    pub subscription: Option<String>,
    #[serde(rename = "type")]
    pub resource_type: Option<String>,
    pub environment: Option<String>,
    pub risk: Option<String>,
    /// `key` or `key=value`; several joined with `;` must all match. Keys and values are
    /// compared case-insensitively, values exactly.
    pub tag: Option<String>,
    /// Free text over name, resource group, type, id, subscription name and `key=value` tags.
    pub q: Option<String>,
    /// `1` or `true`: only publicly exposed resources.
    pub exposed: Option<String>,
    /// Violations only.
    pub severity: Option<String>,
    /// Violations only: `security` | `hygiene`.
    pub lane: Option<String>,
    /// Violations only: one control id (case-insensitive).
    pub control: Option<String>,
    pub page: Option<u32>,
    pub page_size: Option<u32>,
    pub sort: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Dim {
    Subscription,
    Type,
    Environment,
    Risk,
    Tag,
}

fn norm(v: &Option<String>) -> Option<String> {
    v.as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_lowercase)
}

/// Normalized filter values, lower-cased once.
#[derive(Clone)]
struct Filter {
    subscription: Option<String>,
    resource_type: Option<String>,
    environment: Option<String>,
    risk: Option<String>,
    tags: Vec<(String, Option<String>)>,
    q: Option<String>,
    exposed: bool,
    severity: Option<String>,
    lane: Option<String>,
    control: Option<String>,
}

impl Filter {
    fn from_query(q: &EstateQuery) -> Self {
        let tags = q
            .tag
            .as_deref()
            .unwrap_or("")
            .split(';')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|t| match t.split_once('=') {
                Some((k, v)) => (
                    k.trim().to_lowercase(),
                    Some(v.trim().to_lowercase()).filter(|v| !v.is_empty()),
                ),
                None => (t.to_lowercase(), None),
            })
            .filter(|(k, _)| !k.is_empty())
            .collect();
        Self {
            subscription: norm(&q.subscription),
            resource_type: norm(&q.resource_type),
            environment: norm(&q.environment),
            risk: norm(&q.risk),
            tags,
            q: norm(&q.q),
            exposed: matches!(norm(&q.exposed).as_deref(), Some("1" | "true" | "yes")),
            severity: norm(&q.severity),
            lane: norm(&q.lane),
            control: norm(&q.control),
        }
    }

    fn row_matches(&self, r: &EstateRow, skip: Option<Dim>) -> bool {
        let on = |d: Dim| skip != Some(d);
        if on(Dim::Subscription) {
            if let Some(s) = &self.subscription {
                if !r.subscription_id.eq_ignore_ascii_case(s) {
                    return false;
                }
            }
        }
        if on(Dim::Type) {
            if let Some(t) = &self.resource_type {
                if !r.resource_type.eq_ignore_ascii_case(t) {
                    return false;
                }
            }
        }
        if on(Dim::Environment) {
            if let Some(e) = &self.environment {
                if !r.environment.eq_ignore_ascii_case(e) {
                    return false;
                }
            }
        }
        if on(Dim::Risk) {
            if let Some(k) = &self.risk {
                // `at_risk` is the Overview drill-down: high or critical.
                let ok = match k.as_str() {
                    "at_risk" => r.risk >= Risk::High,
                    "violating" => r.risk >= Risk::Low,
                    other => r.risk.as_str() == other,
                };
                if !ok {
                    return false;
                }
            }
        }
        if on(Dim::Tag) {
            for (key, value) in &self.tags {
                let hit = r.tags.iter().any(|(k, v)| {
                    k.to_lowercase() == *key && value.as_ref().is_none_or(|want| v.to_lowercase() == *want)
                });
                if !hit {
                    return false;
                }
            }
        }
        if self.exposed && r.exposure.is_none() {
            return false;
        }
        if let Some(q) = &self.q {
            let hay = [
                r.name.as_str(),
                r.resource_type.as_str(),
                r.resource_id.as_str(),
                r.subscription_name.as_str(),
                r.resource_group.as_deref().unwrap_or(""),
                r.location.as_deref().unwrap_or(""),
            ];
            let text_hit = hay.iter().any(|h| h.to_lowercase().contains(q.as_str()));
            let tag_hit = r
                .tags
                .iter()
                .any(|(k, v)| format!("{k}={v}").to_lowercase().contains(q.as_str()));
            if !text_hit && !tag_hit {
                return false;
            }
        }
        true
    }

    fn violation_matches(&self, v: &Violation) -> bool {
        if let Some(s) = &self.severity {
            if v.severity.as_str() != s {
                return false;
            }
        }
        if let Some(l) = &self.lane {
            if l != "all" && v.lane != *l {
                return false;
            }
        }
        if let Some(c) = &self.control {
            if !v.control_id.eq_ignore_ascii_case(c) {
                return false;
            }
        }
        true
    }
}

fn filtered<'a>(estate: &'a Estate, f: &Filter) -> Vec<&'a EstateRow> {
    estate.rows.iter().filter(|r| f.row_matches(r, None)).collect()
}

fn filtered_violations<'a>(estate: &'a Estate, f: &Filter) -> Vec<&'a Violation> {
    let rows: Vec<bool> = estate.rows.iter().map(|r| f.row_matches(r, None)).collect();
    let mut out: Vec<&Violation> = estate
        .violations
        .iter()
        .filter(|v| rows[v.row] && f.violation_matches(v))
        .collect();
    // Most severe first, then production, then oldest.
    out.sort_by(|a, b| {
        severity_rank(&b.severity)
            .cmp(&severity_rank(&a.severity))
            .then_with(|| (b.environment == "prod").cmp(&(a.environment == "prod")))
            .then_with(|| a.opened_at.cmp(&b.opened_at))
            .then_with(|| a.name.cmp(&b.name))
            .then_with(|| a.control_id.cmp(&b.control_id))
    });
    out
}

fn sort_rows(rows: &mut [&EstateRow], sort: Option<&str>) {
    let by_name = |a: &&EstateRow, b: &&EstateRow| a.name.to_lowercase().cmp(&b.name.to_lowercase());
    match sort.unwrap_or("risk") {
        "name" => rows.sort_by(by_name),
        "type" => rows.sort_by(|a, b| a.resource_type.cmp(&b.resource_type).then_with(|| by_name(a, b))),
        "subscription" => rows.sort_by(|a, b| {
            a.subscription_name
                .to_lowercase()
                .cmp(&b.subscription_name.to_lowercase())
                .then_with(|| by_name(a, b))
        }),
        _ => rows.sort_by(|a, b| {
            b.risk
                .cmp(&a.risk)
                .then_with(|| b.violations.total().cmp(&a.violations.total()))
                .then_with(|| (b.environment == "prod").cmp(&(a.environment == "prod")))
                .then_with(|| by_name(a, b))
        }),
    }
}

fn page_bounds(q: &EstateQuery, total: usize) -> (u32, u32, usize, usize) {
    let page_size = q.page_size.unwrap_or(DEFAULT_PAGE_SIZE).clamp(1, MAX_PAGE_SIZE);
    let page = q.page.unwrap_or(0);
    let start = (page as usize).saturating_mul(page_size as usize).min(total);
    let end = start.saturating_add(page_size as usize).min(total);
    (page, page_size, start, end)
}

// ---- aggregates --------------------------------------------------------------------------

fn count_by<'a, I, F>(rows: I, key: F) -> Vec<(String, u64)>
where
    I: Iterator<Item = &'a EstateRow>,
    F: Fn(&EstateRow) -> String,
{
    let mut m: BTreeMap<String, u64> = BTreeMap::new();
    for r in rows {
        *m.entry(key(r)).or_default() += 1;
    }
    let mut v: Vec<(String, u64)> = m.into_iter().collect();
    v.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    v
}

/// Tag key accumulator: first spelling, resource count, values by lower-cased value.
type TagAcc = (String, u64, BTreeMap<String, (String, u64)>);
/// Tag key facet: key, resource count, (value, count) most common first.
type TagFacet = (String, u64, Vec<(String, u64)>);

fn facets(estate: &Estate, f: &Filter) -> Value {
    let except = |d: Dim| estate.rows.iter().filter(move |r| f.row_matches(r, Some(d)));

    let mut subs: BTreeMap<String, (String, String, u64)> = BTreeMap::new();
    for r in except(Dim::Subscription) {
        let e = subs
            .entry(r.subscription_id.to_ascii_lowercase())
            .or_insert_with(|| (r.subscription_id.clone(), r.subscription_name.clone(), 0));
        e.2 += 1;
    }
    let mut subscriptions: Vec<Value> = subs
        .into_values()
        .map(|(id, name, count)| json!({ "id": id, "name": name, "count": count }))
        .collect();
    subscriptions.sort_by_key(|v| v["name"].as_str().unwrap_or_default().to_lowercase());

    let types: Vec<Value> = count_by(except(Dim::Type), |r| r.resource_type.to_lowercase())
        .into_iter()
        .map(|(value, count)| json!({ "value": value, "count": count }))
        .collect();
    let environments: Vec<Value> = count_by(except(Dim::Environment), |r| r.environment.clone())
        .into_iter()
        .map(|(value, count)| json!({ "value": value, "count": count }))
        .collect();
    let risk_counts = count_by(except(Dim::Risk), |r| r.risk.as_str().to_string());
    let risks: Vec<Value> = RISKS
        .iter()
        .map(|k| {
            let count = risk_counts
                .iter()
                .find(|(v, _)| v == k.as_str())
                .map_or(0, |(_, c)| *c);
            json!({ "value": k.as_str(), "count": count })
        })
        .collect();

    // Tag keys grouped case-insensitively; the first spelling seen is shown.
    let mut keys: BTreeMap<String, TagAcc> = BTreeMap::new();
    for r in except(Dim::Tag) {
        // A resource tagged both "Env" and "env" counts once under the merged key.
        let mut seen = std::collections::BTreeSet::new();
        for (k, v) in &r.tags {
            if !seen.insert(k.to_lowercase()) {
                continue;
            }
            let e = keys
                .entry(k.to_lowercase())
                .or_insert_with(|| (k.clone(), 0, BTreeMap::new()));
            e.1 += 1;
            let ve = e.2.entry(v.to_lowercase()).or_insert_with(|| (v.clone(), 0));
            ve.1 += 1;
        }
    }
    let mut tags: Vec<TagFacet> = keys
        .into_values()
        .map(|(key, count, values)| {
            let mut vals: Vec<(String, u64)> = values.into_values().collect();
            vals.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
            (key, count, vals)
        })
        .collect();
    tags.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.to_lowercase().cmp(&b.0.to_lowercase())));
    let tag_keys_total = tags.len();
    let tags: Vec<Value> = tags
        .into_iter()
        .take(MAX_TAG_KEYS)
        .map(|(key, count, vals)| {
            let distinct = vals.len();
            json!({
                "key": key,
                "count": count,
                "distinct_values": distinct,
                "values": vals.into_iter().take(MAX_TAG_VALUES)
                    .map(|(value, count)| json!({ "value": value, "count": count }))
                    .collect::<Vec<_>>(),
            })
        })
        .collect();

    json!({
        "subscriptions": subscriptions,
        "types": types,
        "environments": environments,
        "risks": risks,
        "tags": tags,
        "tag_keys_total": tag_keys_total,
    })
}

fn risk_counts<'a>(rows: impl Iterator<Item = &'a EstateRow>) -> BTreeMap<&'static str, u64> {
    let mut m: BTreeMap<&'static str, u64> = RISKS.iter().map(|r| (r.as_str(), 0)).collect();
    for r in rows {
        *m.entry(r.risk.as_str()).or_default() += 1;
    }
    m
}

fn is_stale(last: Option<DateTime<Utc>>, last_scan_at: Option<DateTime<Utc>>) -> bool {
    match (last, last_scan_at) {
        (None, _) => true,
        (Some(l), Some(scan)) => l < scan,
        (Some(_), None) => false,
    }
}

fn totals(estate: &Estate, rows: &[&EstateRow]) -> Value {
    let mut sev = SevCounts::default();
    let (mut hygiene, mut excepted, mut in_grace, mut exposed, mut prod) = (0, 0, 0, 0, 0);
    let mut subs = BTreeSet::new();
    for r in rows {
        sev.merge(&r.violations);
        hygiene += r.hygiene_violations;
        excepted += r.excepted;
        in_grace += r.in_grace;
        exposed += u64::from(r.exposure.is_some());
        prod += u64::from(r.environment == "prod");
        subs.insert(r.subscription_id.to_ascii_lowercase());
    }
    let by_risk = risk_counts(rows.iter().copied());
    json!({
        "resources": rows.len(),
        "subscriptions": subs.len(),
        "subscriptions_tracked": estate.subscriptions.len(),
        "prod_resources": prod,
        "by_risk": by_risk,
        "at_risk": by_risk["critical"] + by_risk["high"],
        "violations": sev,
        "violations_total": sev.total(),
        "hygiene_violations": hygiene,
        "excepted": excepted,
        "in_grace": in_grace,
        "exposed": exposed,
    })
}

fn by_subscription(estate: &Estate, rows: &[&EstateRow]) -> Vec<Value> {
    struct Acc {
        id: String,
        name: String,
        resources: u64,
        rows: Vec<usize>,
        sev: SevCounts,
        exposed: u64,
    }
    let mut m: BTreeMap<String, Acc> = BTreeMap::new();
    for (i, r) in rows.iter().enumerate() {
        let a = m.entry(r.subscription_id.to_ascii_lowercase()).or_insert_with(|| Acc {
            id: r.subscription_id.clone(),
            name: r.subscription_name.clone(),
            resources: 0,
            rows: Vec::new(),
            sev: SevCounts::default(),
            exposed: 0,
        });
        a.resources += 1;
        a.rows.push(i);
        a.sev.merge(&r.violations);
        a.exposed += u64::from(r.exposure.is_some());
    }
    let mut out: Vec<(u64, u64, Value)> = m
        .into_iter()
        .map(|(key, a)| {
            let by_risk = risk_counts(a.rows.iter().map(|i| rows[*i]));
            let last = estate.subscriptions.get(&key).and_then(|(_, l)| *l);
            let at_risk = by_risk["critical"] + by_risk["high"];
            (
                at_risk,
                a.sev.total(),
                json!({
                    "id": a.id,
                    "name": a.name,
                    "resources": a.resources,
                    "by_risk": by_risk,
                    "at_risk": at_risk,
                    "violations": a.sev,
                    "violations_total": a.sev.total(),
                    "exposed": a.exposed,
                    "last_success": last,
                    "stale": is_stale(last, estate.last_scan_at),
                }),
            )
        })
        .collect();
    out.sort_by(|a, b| {
        b.0.cmp(&a.0)
            .then_with(|| b.1.cmp(&a.1))
            .then_with(|| a.2["name"].as_str().cmp(&b.2["name"].as_str()))
    });
    out.into_iter().map(|(_, _, v)| v).collect()
}

fn by_control(violations: &[&Violation], limit: usize) -> Vec<Value> {
    #[derive(Default)]
    struct Acc {
        count: u64,
        resources: BTreeSet<String>,
        worst: Option<Severity>,
        lane: String,
        prod: u64,
    }
    let mut m: BTreeMap<String, Acc> = BTreeMap::new();
    for v in violations {
        let a = m.entry(v.control_id.clone()).or_default();
        a.count += 1;
        a.resources.insert(v.resource_id.to_ascii_lowercase());
        if a.worst.as_ref().is_none_or(|w| severity_rank(&v.severity) > severity_rank(w)) {
            a.worst = Some(v.severity.clone());
        }
        a.lane.clone_from(&v.lane);
        a.prod += u64::from(v.environment == "prod");
    }
    let mut out: Vec<(String, Acc)> = m.into_iter().collect();
    out.sort_by(|a, b| {
        let rank = |x: &Acc| x.worst.as_ref().map_or(0, severity_rank);
        rank(&b.1)
            .cmp(&rank(&a.1))
            .then_with(|| b.1.count.cmp(&a.1.count))
            .then_with(|| a.0.cmp(&b.0))
    });
    out.into_iter()
        .take(limit)
        .map(|(control_id, a)| {
            json!({
                "control_id": control_id,
                "lane": a.lane,
                "severity": a.worst.as_ref().map(|s| s.as_str()),
                "violations": a.count,
                "resources": a.resources.len(),
                "prod": a.prod,
            })
        })
        .collect()
}

fn by_type(rows: &[&EstateRow], limit: usize) -> Vec<Value> {
    let mut m: BTreeMap<String, (u64, u64, u64)> = BTreeMap::new();
    for r in rows {
        let e = m.entry(r.resource_type.to_lowercase()).or_default();
        e.0 += 1;
        e.1 += u64::from(r.risk >= Risk::High);
        e.2 += r.violations.total();
    }
    let mut out: Vec<(String, (u64, u64, u64))> = m.into_iter().collect();
    out.sort_by(|a, b| {
        b.1 .2
            .cmp(&a.1 .2)
            .then_with(|| b.1 .0.cmp(&a.1 .0))
            .then_with(|| a.0.cmp(&b.0))
    });
    out.into_iter()
        .take(limit)
        .map(|(t, (resources, at_risk, violations))| {
            json!({ "type": t, "resources": resources, "at_risk": at_risk, "violations": violations })
        })
        .collect()
}

// ---- handlers ----------------------------------------------------------------------------

fn internal(e: anyhow::Error) -> StatusCode {
    tracing::error!("estate read failed: {e:#}");
    StatusCode::INTERNAL_SERVER_ERROR
}

/// `GET /api/freshness`: when Azure data was last read, per source and per subscription.
pub(crate) async fn freshness(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Value>, StatusCode> {
    require_session(&state, &headers)?;
    let run = |src: &'static str| {
        let pool = state.pool.clone();
        async move { db::scan_run_status(&pool, src).await }
    };
    // Scans are tenant-wide, so a raw error can name an untracked subscription: the header
    // only says that an attempt failed; operators read details on the operations pages.
    let redact = |r: Option<db::ScanRunInfo>| {
        r.map(|mut r| {
            r.error = None;
            r
        })
    };
    let (rg_success, rg_attempt) = run(RESOURCE_GRAPH).await.map_err(internal)?;
    let (net_success, net_attempt) = run(NETWORK_EXPOSURE).await.map_err(internal)?;
    let (rg_attempt, net_attempt) = (redact(rg_attempt), redact(net_attempt));
    let last_scan_at = db::last_finished_scan_started_at(&state.pool)
        .await
        .map_err(internal)?;
    let tracked = db::tracked_subscription_ids(&state.pool).await.map_err(internal)?;
    let subs = db::list_subscriptions(&state.pool).await.map_err(internal)?;
    let coverage: HashMap<String, Option<DateTime<Utc>>> = db::list_coverage(&state.pool)
        .await
        .map_err(internal)?
        .into_iter()
        .filter(|c| c.source == RESOURCE_GRAPH)
        .map(|c| (c.subscription_id.as_str().to_ascii_lowercase(), c.last_success))
        .collect();
    let scope_refreshed_at = subs
        .iter()
        .filter(|s| in_scope(&tracked, s.id.as_str()))
        .filter_map(|s| s.last_refresh)
        .max();
    let mut subscriptions: Vec<Value> = subs
        .iter()
        .filter(|s| in_scope(&tracked, s.id.as_str()))
        .map(|s| {
            let last = coverage.get(&s.id.as_str().to_ascii_lowercase()).copied().flatten();
            json!({
                "id": s.id.as_str(),
                "name": s.name,
                "last_success": last,
                "stale": is_stale(last, last_scan_at),
            })
        })
        .collect();
    subscriptions.sort_by_key(|v| v["name"].as_str().unwrap_or_default().to_lowercase());
    let stale = subscriptions.iter().filter(|v| v["stale"] == json!(true)).count();
    Ok(Json(json!({
        "now": Utc::now(),
        "scan_running": state.scan_lock.try_lock().is_err(),
        "resource_scan": { "last_success": rg_success, "last_attempt": rg_attempt },
        "network_scan": { "last_success": net_success, "last_attempt": net_attempt },
        "scope_refreshed_at": scope_refreshed_at,
        "subscriptions_tracked": subscriptions.len(),
        "subscriptions_stale": stale,
        "subscriptions": subscriptions,
    })))
}

/// `GET /api/estate`: filtered, faceted, paged resources plus the Overview aggregates.
pub(crate) async fn estate(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<EstateQuery>,
) -> Result<Json<Value>, StatusCode> {
    require_session(&state, &headers)?;
    let estate = load_estate(&state).await.map_err(internal)?;
    let f = Filter::from_query(&q);
    let mut rows = filtered(&estate, &f);
    let total = rows.len();
    let totals = totals(&estate, &rows);
    let subs = by_subscription(&estate, &rows);
    let types = by_type(&rows, 10);
    // Overview's top controls: every lane and severity of the filtered resources.
    let violations = filtered_violations(&estate, &Filter { severity: None, lane: None, control: None, ..f.clone() });
    let controls = by_control(&violations, 10);
    sort_rows(&mut rows, q.sort.as_deref());
    let (page, page_size, start, end) = page_bounds(&q, total);
    Ok(Json(json!({
        "as_of": estate.as_of,
        "last_scan_at": estate.last_scan_at,
        "total": total,
        "page": page,
        "page_size": page_size,
        "rows": &rows[start..end],
        "facets": facets(&estate, &f),
        "totals": totals,
        "by_subscription": subs,
        "top_types": types,
        "top_controls": controls,
    })))
}

/// `GET /api/estate/violations`: actionable violations on the filtered resources.
pub(crate) async fn violations(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<EstateQuery>,
) -> Result<Json<Value>, StatusCode> {
    require_session(&state, &headers)?;
    let estate = load_estate(&state).await.map_err(internal)?;
    let f = Filter::from_query(&q);
    let list = filtered_violations(&estate, &f);
    let mut sev = SevCounts::default();
    let mut lanes: BTreeMap<String, u64> = BTreeMap::new();
    for v in &list {
        sev.add(&v.severity, 1);
        *lanes.entry(v.lane.clone()).or_default() += 1;
    }
    let (page, page_size, start, end) = page_bounds(&q, list.len());
    Ok(Json(json!({
        "as_of": estate.as_of,
        "last_scan_at": estate.last_scan_at,
        "total": list.len(),
        "page": page,
        "page_size": page_size,
        "by_severity": sev,
        "by_lane": lanes,
        "by_control": by_control(&list, 50),
        "rows": &list[start..end],
    })))
}

fn fmt_time(t: Option<DateTime<Utc>>) -> String {
    t.map(|t| t.format("%Y-%m-%d %H:%M UTC").to_string())
        .unwrap_or_else(|| "never".into())
}

fn filter_summary(q: &EstateQuery) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for (label, v) in [
        ("Subscription", &q.subscription),
        ("Resource type", &q.resource_type),
        ("Environment", &q.environment),
        ("Risk", &q.risk),
        ("Tag", &q.tag),
        ("Search", &q.q),
        ("Publicly exposed only", &q.exposed),
        ("Severity", &q.severity),
        ("Lane", &q.lane),
        ("Control", &q.control),
    ] {
        if let Some(v) = v.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            out.push((label.to_string(), v.to_string()));
        }
    }
    out
}

pub(crate) fn build_workbook(estate: &Estate, q: &EstateQuery) -> anyhow::Result<Vec<u8>> {
    let f = Filter::from_query(q);
    let mut rows = filtered(estate, &f);
    sort_rows(&mut rows, Some("risk"));
    let violations = filtered_violations(estate, &f);
    let row_ids: BTreeSet<String> = rows.iter().map(|r| r.resource_id.to_ascii_lowercase()).collect();

    // Summary
    let t = totals(estate, &rows);
    let n = |v: &Value| Cell::Num(v.as_u64().unwrap_or(0) as f64);
    let mut summary = Sheet {
        name: "Summary".into(),
        header: vec!["EstateTrace export".into(), String::new()],
        rows: Vec::new(),
        table: false,
    };
    let kv = |s: &mut Sheet, k: &str, v: Cell| s.rows.push(vec![Cell::from(k), v]);
    kv(&mut summary, "Exported at", Cell::from(fmt_time(Some(estate.as_of))));
    kv(&mut summary, "Azure data as of (last completed scan)", Cell::from(fmt_time(estate.last_scan_at)));
    let filters = filter_summary(q);
    if filters.is_empty() {
        kv(&mut summary, "Filters", Cell::from("none (whole tracked estate)"));
    }
    for (k, v) in filters {
        kv(&mut summary, &format!("Filter: {k}"), Cell::from(v));
    }
    summary.rows.push(vec![]);
    kv(&mut summary, "Resources", n(&t["resources"]));
    kv(&mut summary, "Subscriptions", n(&t["subscriptions"]));
    kv(&mut summary, "Production resources", n(&t["prod_resources"]));
    kv(&mut summary, "Resources at high or critical risk", n(&t["at_risk"]));
    for r in RISKS {
        kv(&mut summary, &format!("Risk: {}", r.label()), n(&t["by_risk"][r.as_str()]));
    }
    kv(&mut summary, "Security violations: critical", n(&t["violations"]["critical"]));
    kv(&mut summary, "Security violations: high", n(&t["violations"]["high"]));
    kv(&mut summary, "Security violations: medium", n(&t["violations"]["medium"]));
    kv(&mut summary, "Security violations: low", n(&t["violations"]["low"]));
    kv(&mut summary, "Hygiene violations", n(&t["hygiene_violations"]));
    kv(&mut summary, "Excepted findings", n(&t["excepted"]));
    kv(&mut summary, "Findings in grace period", n(&t["in_grace"]));
    kv(&mut summary, "Publicly exposed resources", n(&t["exposed"]));
    summary.rows.push(vec![]);
    kv(
        &mut summary,
        "Risk rule",
        Cell::from(
            "Highest severity of a resource's open, actionable security-lane violations. \
             Excepted and in-grace findings do not count. 'Not assessed' means no control or \
             network check evaluated the resource.",
        ),
    );

    // By subscription
    let mut subs = Sheet::table(
        "By subscription",
        &[
            "Subscription", "Subscription ID", "Resources", "Critical risk", "High risk",
            "Medium risk", "Low risk", "None found", "Not assessed", "Security violations",
            "Publicly exposed", "Data as of", "Behind last scan",
        ],
    );
    for s in by_subscription(estate, &rows) {
        let last = s["last_success"].as_str().and_then(|t| DateTime::parse_from_rfc3339(t).ok());
        subs.rows.push(vec![
            Cell::from(s["name"].as_str().unwrap_or_default()),
            Cell::from(s["id"].as_str().unwrap_or_default()),
            n(&s["resources"]),
            n(&s["by_risk"]["critical"]),
            n(&s["by_risk"]["high"]),
            n(&s["by_risk"]["medium"]),
            n(&s["by_risk"]["low"]),
            n(&s["by_risk"]["none"]),
            n(&s["by_risk"]["not_assessed"]),
            n(&s["violations_total"]),
            n(&s["exposed"]),
            Cell::from(fmt_time(last.map(|t| t.with_timezone(&Utc)))),
            Cell::from(if s["stale"] == json!(true) { "yes" } else { "no" }),
        ]);
    }

    // Resources, one column per tag key (case-insensitive, first spelling).
    let mut tag_keys: BTreeMap<String, String> = BTreeMap::new();
    for r in &rows {
        for k in r.tags.keys() {
            tag_keys.entry(k.to_lowercase()).or_insert_with(|| k.clone());
        }
    }
    let mut header: Vec<String> = [
        "Name", "Risk", "Critical", "High", "Medium", "Low", "Hygiene", "Excepted", "In grace",
        "Public exposure", "Environment", "Type", "Subscription", "Resource group", "Location",
        "Last seen", "Resource ID",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    header.extend(tag_keys.values().map(|k| format!("tag: {k}")));
    let mut res = Sheet {
        name: "Resources".into(),
        header,
        rows: Vec::with_capacity(rows.len()),
        table: true,
    };
    for r in &rows {
        let lower: HashMap<String, &String> = r.tags.iter().map(|(k, v)| (k.to_lowercase(), v)).collect();
        let mut cells = vec![
            Cell::from(r.name.clone()),
            Cell::from(r.risk.label()),
            Cell::from(r.violations.critical),
            Cell::from(r.violations.high),
            Cell::from(r.violations.medium),
            Cell::from(r.violations.low),
            Cell::from(r.hygiene_violations),
            Cell::from(r.excepted),
            Cell::from(r.in_grace),
            Cell::from(r.exposure.clone()),
            Cell::from(r.environment.clone()),
            Cell::from(r.resource_type.clone()),
            Cell::from(r.subscription_name.clone()),
            Cell::from(r.resource_group.clone()),
            Cell::from(r.location.clone()),
            Cell::from(fmt_time(Some(r.last_seen))),
            Cell::from(r.resource_id.clone()),
        ];
        cells.extend(tag_keys.keys().map(|k| Cell::from(lower.get(k).map(|v| (*v).clone()))));
        res.rows.push(cells);
    }

    // Violations
    let mut vio = Sheet::table(
        "Violations",
        &[
            "Severity", "Control", "Lane", "Resource", "Environment", "Type", "Subscription",
            "Resource group", "Opened", "Age (days)", "Detail", "Policy pack", "Resource ID",
        ],
    );
    for v in &violations {
        vio.rows.push(vec![
            Cell::from(v.severity.as_str()),
            Cell::from(v.control_id.clone()),
            Cell::from(v.lane.clone()),
            Cell::from(v.name.clone()),
            Cell::from(v.environment.clone()),
            Cell::from(v.resource_type.clone()),
            Cell::from(v.subscription_name.clone()),
            Cell::from(v.resource_group.clone()),
            Cell::from(fmt_time(Some(v.opened_at))),
            Cell::from(v.age_days),
            Cell::from(v.detail.clone()),
            Cell::from(v.pack_id.clone()),
            Cell::from(v.resource_id.clone()),
        ]);
    }

    // Public exposure on the filtered resources
    let mut exp = Sheet::table(
        "Public exposure",
        &[
            "Resource", "Verdict", "Type", "Subscription", "Resource group", "Public network access",
            "Default action", "Offending rules", "Evaluated", "Resource ID",
        ],
    );
    for e in estate
        .exposure
        .iter()
        .filter(|e| row_ids.contains(&e.resource_id.to_ascii_lowercase()))
    {
        let offending: Vec<String> = e
            .offending_entries
            .iter()
            .map(|o| o.raw.clone())
            .collect();
        exp.rows.push(vec![
            Cell::from(e.name.clone()),
            Cell::from(e.verdict.as_str()),
            Cell::from(e.resource_type.clone()),
            Cell::from(e.subscription_name.clone()),
            Cell::from(e.resource_group.clone()),
            Cell::from(e.public_network_access.clone()),
            Cell::from(e.default_action.clone()),
            Cell::from(offending.join(", ")),
            Cell::from(fmt_time(Some(e.evaluated_at))),
            Cell::from(e.resource_id.clone()),
        ]);
    }

    xlsx::write_workbook(&[summary, subs, res, vio, exp])
}

/// `GET /api/estate/export.xlsx`: the filtered estate as an Excel workbook (whole filtered
/// set, not one page). Read-only, so a session is enough; the browser downloads it through
/// `apiBlob` with the session header, never with the token in the URL.
pub(crate) async fn export_xlsx(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<EstateQuery>,
) -> Result<impl IntoResponse, StatusCode> {
    require_session(&state, &headers)?;
    let estate = load_estate(&state).await.map_err(internal)?;
    let bytes = build_workbook(&estate, &q).map_err(internal)?;
    let filename = format!(
        "attachment; filename=\"estatetrace-{}.xlsx\"",
        estate.as_of.format("%Y%m%d-%H%M")
    );
    Ok((
        StatusCode::OK,
        [
            (
                header::CONTENT_TYPE,
                "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet".to_string(),
            ),
            (header::CONTENT_DISPOSITION, filename),
            (header::CACHE_CONTROL, "no-store".to_string()),
        ],
        bytes,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::router;
    use axum::body::Body;
    use axum::http::Request;
    use chrono::Duration;
    use http_body_util::BodyExt;
    use std::io::Read;
    use tower::ServiceExt;

    const TRACKED: &str = "11111111-aaaa-4aaa-8aaa-111111111111";
    const UNTRACKED: &str = "22222222-bbbb-4bbb-8bbb-222222222222";

    fn rid(sub: &str, name: &str) -> String {
        format!("/subscriptions/{sub}/resourceGroups/rg-app/providers/Microsoft.Storage/storageAccounts/{name}")
    }

    async fn observe(pool: &sqlx::SqlitePool, sub: &str, name: &str, tags: Value) {
        let r = rid(sub, name);
        db::insert_observation(
            pool,
            &ResourceObservation {
                id: format!("obs-{r}"),
                provider: Provider::Azure,
                resource_id: ResourceId::new(r),
                tenant_id: TenantId::new("tenant-1"),
                subscription_id: SubscriptionId::new(sub),
                resource_type: "Microsoft.Storage/storageAccounts".into(),
                name: name.into(),
                location: Some("eastus".into()),
                resource_group: Some("rg-app".into()),
                tags,
                properties: json!({ "big": "x" }),
                scan_id: "scan-1".into(),
                observation_time: Utc::now(),
                evidence_available: true,
                lifecycle_epoch: 1,
                arm_meta: json!({}),
            },
        )
        .await
        .unwrap();
    }

    async fn finding(
        pool: &sqlx::SqlitePool,
        sub: &str,
        name: &str,
        control: &str,
        outcome: &str,
        severity: &str,
        lane: &str,
    ) {
        let at = (Utc::now() - Duration::days(3)).to_rfc3339();
        sqlx::query(
            "INSERT INTO finding_intervals(id, pack_id, pack_revision, clause_revision, resource_id,
                subscription_id, control_id, outcome, severity, environment, detail, evidence_json,
                opened_at, opened_scan_id, first_observation_id, last_evaluated_at, last_scan_id,
                last_observation_id)
             VALUES(?, 'PACK-1', '1', '1', ?, ?, ?, ?, ?, 'prod', 'detail', ?, ?, 'scan-1', 'o', ?, 'scan-1', 'o')",
        )
        .bind(format!("f-{sub}-{name}-{control}"))
        .bind(rid(sub, name))
        .bind(sub)
        .bind(control)
        .bind(outcome)
        .bind(severity)
        .bind(json!({ "lane": lane }).to_string())
        .bind(&at)
        .bind(&at)
        .execute(pool)
        .await
        .unwrap();
    }

    fn exposure(sub: &str, name: &str) -> NetworkExposureResult {
        NetworkExposureResult {
            resource_id: rid(sub, name),
            subscription_id: sub.into(),
            subscription_name: None,
            tenant_id: "tenant-1".into(),
            resource_type: "Microsoft.Storage/storageAccounts".into(),
            name: name.into(),
            resource_group: Some("rg-app".into()),
            location: None,
            verdict: NetworkAclVerdict::UnrestrictedPublic,
            outcome: EvalOutcome::Fail,
            public_network_access: Some("Enabled".into()),
            default_action: Some("Allow".into()),
            bypass: None,
            offending_entries: vec![],
            known_network_matches: vec![],
            microsoft_excluded: vec![],
            private_matches: vec![],
            notes: vec![],
            evaluated_at: Utc::now(),
        }
    }

    /// Tracked subscription with five resources covering every risk case, and an untracked
    /// one whose failing, exposed resource must never surface.
    async fn seeded() -> (axum::Router, String, AppState) {
        let dir = tempfile::tempdir().unwrap();
        let state = AppState::bootstrap_in(dir.path().to_path_buf()).await.unwrap();
        let _kept = dir.keep();
        let pool = &state.pool;
        db::upsert_tenant(
            pool,
            &TenantInfo {
                id: TenantId::new("tenant-1"),
                name: "Tenant".into(),
                needs_sign_in: false,
                last_refresh: Some(Utc::now()),
                access_issue: None,
            },
        )
        .await
        .unwrap();
        for (id, name, decision) in [
            (TRACKED, "Prod Payments", DecisionKind::Track),
            (UNTRACKED, "Secret Lab", DecisionKind::Exclude),
        ] {
            db::upsert_subscription(
                pool,
                &SubscriptionInfo {
                    id: SubscriptionId::new(id),
                    tenant_id: TenantId::new("tenant-1"),
                    name: name.into(),
                    state: "Enabled".into(),
                    quota_id: None,
                    tags: json!({}),
                    access_issue: None,
                    last_refresh: Some(Utc::now()),
                    metadata_read: true,
                },
            )
            .await
            .unwrap();
            db::insert_scope_decision(
                pool,
                &ScopeDecision {
                    id: format!("d-{id}"),
                    provider: Provider::Azure,
                    tenant_id: TenantId::new("tenant-1"),
                    subscription_id: Some(SubscriptionId::new(id)),
                    decision,
                    source: DecisionSource::Explicit,
                    matching_rule_id: None,
                    reason: None,
                    effective_from: Utc::now(),
                    effective_to: None,
                },
            )
            .await
            .unwrap();
        }
        // Observations carry the tracked id upper-cased: scope matching ignores case.
        let t = TRACKED.to_uppercase();
        observe(pool, &t, "stcrit", json!({ "Env": "PROD", "Owner": "payments" })).await;
        observe(pool, &t, "stexcepted", json!({ "env": "prod" })).await;
        observe(pool, &t, "sthygiene", json!({ "env": "dev" })).await;
        observe(pool, &t, "stnothing", json!({})).await;
        observe(pool, &t, "stunknown", json!({ "Owner": "=cmd|' /C calc'!A0" })).await;
        observe(pool, UNTRACKED, "stsecret", json!({ "env": "prod" })).await;

        finding(pool, &t, "stcrit", "CTL-CRIT", "fail", "critical", "security").await;
        finding(pool, &t, "stcrit", "CTL-LOW", "fail", "low", "security").await;
        finding(pool, &t, "stexcepted", "CTL-HIGH", "fail", "high", "security").await;
        finding(pool, &t, "sthygiene", "CTL-TAG", "fail", "medium", "hygiene").await;
        finding(pool, &t, "stunknown", "CTL-U", "unknown", "high", "security").await;
        finding(pool, UNTRACKED, "stsecret", "CTL-CRIT", "fail", "critical", "security").await;
        db::insert_exception(
            pool,
            &ExceptionRecord {
                id: "ex-1".into(),
                control_id: "CTL-HIGH".into(),
                resource_id: Some(rid(&t, "stexcepted")),
                subscription_id: None,
                resource_group: None,
                reason: Some("accepted".into()),
                approved_by: Some("ciso".into()),
                ticket_ref: None,
                expires_at: None,
                created_at: Utc::now(),
            },
        )
        .await
        .unwrap();
        db::replace_network_exposure_findings_for(
            pool,
            &[t.clone(), UNTRACKED.into()],
            &[exposure(&t, "stcrit"), exposure(UNTRACKED, "stsecret")],
        )
        .await
        .unwrap();
        let token = state.session_token.clone();
        (router(state.clone()), token, state)
    }

    async fn get(app: &axum::Router, token: &str, uri: &str) -> (StatusCode, Vec<u8>) {
        let req = Request::builder()
            .uri(uri)
            .header("x-session-token", token)
            .body(Body::empty())
            .unwrap();
        let res = app.clone().oneshot(req).await.unwrap();
        let status = res.status();
        (status, res.into_body().collect().await.unwrap().to_bytes().to_vec())
    }

    async fn get_json(app: &axum::Router, token: &str, uri: &str) -> Value {
        let (status, body) = get(app, token, uri).await;
        assert_eq!(status, StatusCode::OK, "{uri}");
        serde_json::from_slice(&body).unwrap()
    }

    fn names(v: &Value) -> Vec<String> {
        let mut n: Vec<String> = v["rows"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["name"].as_str().unwrap().to_string())
            .collect();
        n.sort();
        n
    }

    #[tokio::test]
    async fn estate_routes_require_a_session() {
        let (app, _, _) = seeded().await;
        for uri in ["/api/freshness", "/api/estate", "/api/estate/violations", "/api/estate/export.xlsx"] {
            let (status, _) = get(&app, "wrong", uri).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED, "{uri}");
        }
    }

    #[tokio::test]
    async fn untracked_rows_never_surface() {
        let (app, token, _) = seeded().await;
        let e = get_json(&app, &token, "/api/estate").await;
        assert_eq!(e["total"], json!(5));
        let text = e.to_string();
        assert!(!text.contains("stsecret") && !text.contains("Secret Lab") && !text.contains(UNTRACKED));
        assert_eq!(e["facets"]["subscriptions"].as_array().unwrap().len(), 1);
        assert_eq!(e["totals"]["exposed"], json!(1));

        let v = get_json(&app, &token, "/api/estate/violations?lane=all").await;
        assert!(!v.to_string().contains("stsecret"));

        let (_, bytes) = get(&app, &token, "/api/estate/export.xlsx").await;
        let mut zip = zip::ZipArchive::new(std::io::Cursor::new(bytes)).unwrap();
        for i in 0..zip.len() {
            let mut s = String::new();
            zip.by_index(i).unwrap().read_to_string(&mut s).unwrap();
            assert!(!s.contains("stsecret") && !s.contains("Secret Lab"), "leak in part {i}");
        }
    }

    #[tokio::test]
    async fn risk_rule() {
        let (app, token, _) = seeded().await;
        let e = get_json(&app, &token, "/api/estate?sort=name").await;
        let risk = |name: &str| {
            e["rows"]
                .as_array()
                .unwrap()
                .iter()
                .find(|r| r["name"] == json!(name))
                .map(|r| r["risk"].as_str().unwrap().to_string())
                .unwrap()
        };
        assert_eq!(risk("stcrit"), "critical", "highest security severity wins");
        assert_eq!(risk("stexcepted"), "none", "an excepted fail is not a violation");
        assert_eq!(risk("sthygiene"), "none", "hygiene does not raise risk");
        assert_eq!(risk("stnothing"), "not_assessed");
        assert_eq!(risk("stunknown"), "not_assessed", "unknown is not clean");
        assert_eq!(e["totals"]["violations"]["critical"], json!(1));
        assert_eq!(e["totals"]["violations"]["low"], json!(1));
        assert_eq!(e["totals"]["hygiene_violations"], json!(1));
        assert_eq!(e["totals"]["excepted"], json!(1));
        assert_eq!(e["totals"]["at_risk"], json!(1));
        // Resource rows are slim: no properties.
        assert!(!e.to_string().contains("\"big\""));

        let v = get_json(&app, &token, "/api/estate/violations").await;
        // Security and hygiene both listed; the excepted one is not.
        assert_eq!(v["total"], json!(3));
        assert_eq!(v["rows"][0]["control_id"], json!("CTL-CRIT"));
        let sec = get_json(&app, &token, "/api/estate/violations?lane=hygiene").await;
        assert_eq!(sec["total"], json!(1));
        let one = get_json(&app, &token, "/api/estate/violations?control=ctl-low").await;
        assert_eq!(one["total"], json!(1));
    }

    #[tokio::test]
    async fn filters_and_facets() {
        let (app, token, _) = seeded().await;
        let e = get_json(&app, &token, "/api/estate?tag=env%3Dprod").await;
        assert_eq!(names(&e), vec!["stcrit", "stexcepted"], "key and value ignore case");
        let e = get_json(&app, &token, "/api/estate?tag=owner").await;
        assert_eq!(names(&e), vec!["stcrit", "stunknown"]);
        let e = get_json(&app, &token, "/api/estate?tag=env%3Dprod%3Bowner").await;
        assert_eq!(names(&e), vec!["stcrit"], "';' joins tag filters with AND");
        let e = get_json(&app, &token, "/api/estate?q=owner%3Dpay").await;
        assert_eq!(names(&e), vec!["stcrit"], "free text searches key=value");
        let e = get_json(&app, &token, "/api/estate?risk=at_risk").await;
        assert_eq!(names(&e), vec!["stcrit"]);
        let e = get_json(&app, &token, "/api/estate?exposed=1").await;
        assert_eq!(names(&e), vec!["stcrit"]);

        // A risk filter narrows the rows but not the risk facet itself.
        let e = get_json(&app, &token, "/api/estate?risk=critical").await;
        let risks = e["facets"]["risks"].as_array().unwrap();
        let count = |k: &str| risks.iter().find(|r| r["value"] == json!(k)).unwrap()["count"].clone();
        assert_eq!(count("not_assessed"), json!(2));
        assert_eq!(count("none"), json!(2));
        // Tag facet groups keys case-insensitively.
        let e = get_json(&app, &token, "/api/estate").await;
        let env = e["facets"]["tags"]
            .as_array()
            .unwrap()
            .iter()
            .find(|t| t["key"].as_str().unwrap().eq_ignore_ascii_case("env"))
            .cloned()
            .unwrap();
        assert_eq!(env["count"], json!(3));
        assert_eq!(env["values"][0]["count"], json!(2), "PROD and prod are one value");

        let p = get_json(&app, &token, "/api/estate?page_size=2&page=2&sort=name").await;
        assert_eq!(p["total"], json!(5));
        assert_eq!(names(&p), vec!["stunknown"]);
    }

    #[tokio::test]
    async fn workbook_has_sheets_and_keeps_formulas_as_text() {
        let (app, token, _) = seeded().await;
        let (status, bytes) = get(&app, &token, "/api/estate/export.xlsx?tag=owner").await;
        assert_eq!(status, StatusCode::OK);
        let mut zip = zip::ZipArchive::new(std::io::Cursor::new(bytes)).unwrap();
        let mut wb = String::new();
        zip.by_name("xl/workbook.xml").unwrap().read_to_string(&mut wb).unwrap();
        for sheet in ["Summary", "By subscription", "Resources", "Violations", "Public exposure"] {
            assert!(wb.contains(&format!("name=\"{sheet}\"")), "{sheet}");
        }
        let mut res = String::new();
        zip.by_name("xl/worksheets/sheet3.xml").unwrap().read_to_string(&mut res).unwrap();
        assert!(res.contains(">stcrit<") && res.contains(">stunknown<"));
        assert!(!res.contains(">stnothing<"), "the export follows the filter");
        assert!(res.contains("tag: Owner"));
        assert!(!res.contains("<f>"), "no formula cells");
        let mut summary = String::new();
        zip.by_name("xl/worksheets/sheet1.xml").unwrap().read_to_string(&mut summary).unwrap();
        assert!(summary.contains("Filter: Tag"));
    }

    #[tokio::test]
    async fn freshness_flags_subscriptions_behind_the_last_scan() {
        let (app, token, state) = seeded().await;
        let f = get_json(&app, &token, "/api/freshness").await;
        assert!(f["resource_scan"]["last_success"].is_null());
        assert_eq!(f["subscriptions_tracked"], json!(1));
        assert_eq!(f["subscriptions_stale"], json!(1), "never read is behind");

        let failed = db::create_scan_run(&state.pool, RESOURCE_GRAPH).await.unwrap();
        db::finish_scan_run(&state.pool, &failed, "failed", Some("boom")).await.unwrap();
        db::upsert_coverage(&state.pool, RESOURCE_GRAPH, TRACKED, None, true, None)
            .await
            .unwrap();
        let f = get_json(&app, &token, "/api/freshness").await;
        assert!(f["resource_scan"]["last_success"].is_null(), "a failed run is not data");
        assert_eq!(f["resource_scan"]["last_attempt"]["completeness"], json!("failed"));
        assert_eq!(f["subscriptions_stale"], json!(0));
        assert!(!f.to_string().contains("boom"), "raw scan errors stay off the header");
        assert!(!f.to_string().contains(UNTRACKED));
    }
}
