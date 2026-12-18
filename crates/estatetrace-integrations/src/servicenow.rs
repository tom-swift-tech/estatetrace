use crate::credentials::{delete_secret, read_secret, snow_account, store_secret};
use anyhow::{anyhow, Context, Result};
use base64::Engine;
use chrono::{DateTime, Duration, NaiveDate, NaiveTime, TimeZone, Utc};
use chrono_tz::Tz;
use reqwest::Client;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use tracing::warn;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceNowConfig {
    pub instance_url: String,
    pub username: String,
    pub operating_scope_services: Vec<String>,
    pub operating_scope_assignment_groups: Vec<String>,
    pub high_priorities: Vec<String>,
    pub ongoing_incident_states: Vec<String>,
    pub refresh_interval_minutes: u64,
    pub operations_timezone: Option<String>,
}

impl Default for ServiceNowConfig {
    fn default() -> Self {
        Self {
            instance_url: String::new(),
            username: String::new(),
            operating_scope_services: vec![],
            operating_scope_assignment_groups: vec![],
            high_priorities: vec!["1".into(), "2".into()],
            ongoing_incident_states: vec![
                "1".into(),
                "2".into(),
                "3".into(),
                "New".into(),
                "In Progress".into(),
                "On Hold".into(),
            ],
            refresh_interval_minutes: 5,
            operations_timezone: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnTicket {
    pub sys_id: String,
    pub number: String,
    pub short_description: String,
    pub state: String,
    pub priority: Option<String>,
    pub assignment_group: Option<String>,
    pub service: Option<String>,
    pub configuration_item: Option<String>,
    /// Reference sys_id of `configuration_item` (the display value is not an identity).
    #[serde(default)]
    pub configuration_item_sys_id: Option<String>,
    /// Reference sys_id of `service`.
    #[serde(default)]
    pub service_sys_id: Option<String>,
    pub planned_start: Option<DateTime<Utc>>,
    pub planned_end: Option<DateTime<Utc>>,
    pub actual_start: Option<DateTime<Utc>>,
    pub actual_end: Option<DateTime<Utc>>,
    pub opened_at: Option<DateTime<Utc>>,
    pub impact_start: Option<DateTime<Utc>>,
    pub link: String,
    pub implementation_outcome: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QueueSnapshot {
    pub refresh_instant: DateTime<Utc>,
    pub timezone: String,
    pub executed: Vec<SnTicket>,
    pub scheduled_today: Vec<SnTicket>,
    pub high_priority_incidents: Vec<SnTicket>,
    pub errors: HashMap<String, String>,
    /// True when any queue hit its page cap, so more rows exist than were fetched.
    #[serde(default)]
    pub truncated: bool,
}

/// A ServiceNow sys_id is 32 lowercase hex characters. Anything else must never
/// reach a query string (M12).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("invalid ServiceNow sys_id: expected 32 lowercase hex characters")]
pub struct InvalidSysId;

pub fn validate_sys_id(s: &str) -> std::result::Result<&str, InvalidSysId> {
    if s.len() == 32 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        Ok(s)
    } else {
        Err(InvalidSysId)
    }
}

/// Encoded-query values are interpolated into `^`-separated queries, so `^` (and
/// line breaks) would let a value inject extra clauses. Reject rather than escape.
pub fn snow_query_value(v: &str) -> Result<&str> {
    if v.contains(['^', '\n', '\r']) {
        return Err(anyhow!("ServiceNow query value contains a forbidden character"));
    }
    Ok(v)
}

/// Max rows per page; also the page-cap truncation threshold.
const PAGE_SIZE: usize = 200;

/// The last allowed page came back full, so there may be more rows than we read.
fn hit_page_cap(last_count: usize, pages_fetched: usize, max_pages: usize) -> bool {
    last_count >= PAGE_SIZE && pages_fetched >= max_pages
}

/// `^ORDERBYsys_id` gives stable offset paging. On `^NQ` queries it orders only the
/// final branch; accepted, the cap flag still reports incomplete reads.
fn paginated_path(table: &str, query: &str, offset: usize) -> String {
    format!(
        "/api/now/table/{table}?sysparm_query={}&sysparm_limit={PAGE_SIZE}&sysparm_offset={offset}",
        urlencoding_lite(&format!("{query}^ORDERBYsys_id"))
    )
}

fn lookup_changes_path(ci_sys_id: &str) -> Result<String> {
    let ci = validate_sys_id(ci_sys_id)?;
    Ok(format!(
        "/api/now/table/change_request?sysparm_query=cmdb_ci={ci}&sysparm_limit=50"
    ))
}

fn task_ci_query(ci_sys_id: &str) -> Result<String> {
    Ok(format!("ci_item={}", validate_sys_id(ci_sys_id)?))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IncidentChangeMatch {
    pub change: SnTicket,
    pub reasons: Vec<String>,
    pub elapsed_to_incident: Option<String>,
    pub match_kind: String,
}

pub struct ServiceNowClient {
    client: Client,
    pub config: ServiceNowConfig,
    password: String,
}

impl ServiceNowClient {
    pub fn connect(config: ServiceNowConfig, password: String) -> Self {
        Self {
            client: Client::builder()
                .timeout(std::time::Duration::from_secs(60))
                .build()
                // Builder only fails on TLS backend init; fall back to the default client.
                .unwrap_or_default(),
            config,
            password,
        }
    }

    pub fn from_stored(config: ServiceNowConfig) -> Result<Self> {
        let password = read_secret(&snow_account(&config.instance_url))?
            .ok_or_else(|| anyhow!("ServiceNow password not in credential store"))?;
        Ok(Self::connect(config, password))
    }

    pub fn save_credentials(config: &ServiceNowConfig, password: &str) -> Result<()> {
        store_secret(&snow_account(&config.instance_url), password)
    }

    pub fn disconnect(instance_url: &str) -> Result<()> {
        delete_secret(&snow_account(instance_url))
    }

    pub async fn test_access(&self) -> Result<Value> {
        let chg = self
            .get_json("/api/now/table/change_request?sysparm_limit=1")
            .await
            .context("change_request access")?;
        let inc = self
            .get_json("/api/now/table/incident?sysparm_limit=1")
            .await
            .context("incident access")?;
        Ok(json!({
            "change_ok": chg.get("result").is_some(),
            "incident_ok": inc.get("result").is_some(),
            "priorities": self.config.high_priorities,
            "ongoing_states": self.config.ongoing_incident_states,
        }))
    }

    async fn get_json(&self, path: &str) -> Result<Value> {
        let base = self.config.instance_url.trim_end_matches('/');
        if !base.starts_with("https://") {
            return Err(anyhow!("ServiceNow instance_url must use https://"));
        }
        let url = format!("{base}{path}");
        let auth = base64::engine::general_purpose::STANDARD
            .encode(format!("{}:{}", self.config.username, self.password));
        let resp = self
            .client
            .get(&url)
            .header("Authorization", format!("Basic {auth}"))
            .header("Accept", "application/json")
            .send()
            .await?;
        let status = resp.status();
        let text = resp.text().await?;
        if status == reqwest::StatusCode::UNAUTHORIZED || status == reqwest::StatusCode::FORBIDDEN {
            return Err(anyhow!("unauthorized or forbidden: {status}"));
        }
        if !status.is_success() {
            return Err(anyhow!("ServiceNow HTTP {status}: {text}"));
        }
        Ok(serde_json::from_str(&text)?)
    }

    /// Returns the rows and whether the page cap truncated them.
    async fn get_paginated(
        &self,
        table: &str,
        query: &str,
        max_pages: usize,
    ) -> Result<(Vec<Value>, bool)> {
        let mut all = Vec::new();
        let mut truncated = false;
        for page in 0..max_pages {
            let offset = page * PAGE_SIZE;
            let path = paginated_path(table, query, offset);
            let data = self.get_json(&path).await?;
            let batch = data
                .get("result")
                .and_then(|v| v.as_array())
                .cloned()
                .unwrap_or_default();
            let count = batch.len();
            all.extend(batch);
            if count < PAGE_SIZE {
                break;
            }
            truncated = hit_page_cap(count, page + 1, max_pages);
        }
        Ok((all, truncated))
    }

    pub async fn lookup_changes_for_ci(&self, ci_sys_id: &str) -> Result<Vec<SnTicket>> {
        // Validate before any HTTP call; the error downcasts to `InvalidSysId` (-> 400).
        let path = lookup_changes_path(ci_sys_id)?;
        let data = self.get_json(&path).await?;
        Ok(parse_tickets(
            &self.config.instance_url,
            data.get("result").unwrap_or(&Value::Null),
            "change",
        ))
    }

    pub async fn refresh_queues(&self, now: DateTime<Utc>) -> Result<QueueSnapshot> {
        let tz_name = self
            .config
            .operations_timezone
            .clone()
            .unwrap_or_else(local_tz_name);
        let mut errors = HashMap::new();
        let mut truncated = false;

        let executed = match self.fetch_executed(now).await {
            Ok((v, t)) => {
                truncated |= t;
                v
            }
            Err(e) => {
                errors.insert("executed".into(), e.to_string());
                vec![]
            }
        };
        let scheduled_today = match self.fetch_scheduled_today(now, &tz_name).await {
            Ok((v, t)) => {
                truncated |= t;
                v
            }
            Err(e) => {
                errors.insert("scheduled_today".into(), e.to_string());
                vec![]
            }
        };
        let high_priority_incidents = match self.fetch_high_priority_incidents().await {
            Ok((v, t)) => {
                truncated |= t;
                v
            }
            Err(e) => {
                errors.insert("high_priority_incidents".into(), e.to_string());
                vec![]
            }
        };

        Ok(QueueSnapshot {
            refresh_instant: now,
            timezone: tz_name,
            executed: dedupe_tickets(executed),
            scheduled_today: dedupe_tickets(scheduled_today),
            high_priority_incidents: dedupe_tickets(high_priority_incidents),
            errors,
            truncated,
        })
    }

    async fn fetch_executed(&self, now: DateTime<Utc>) -> Result<(Vec<SnTicket>, bool)> {
        let start = now - Duration::hours(48);
        // Inclusive 48h boundary: actual end >= start AND actual end <= now
        let query = format!(
            "work_end>={}^work_end<={}^state!=4",
            fmt_snow(start),
            fmt_snow(now)
        );
        let (rows, truncated) = self.get_paginated("change_request", &query, 10).await?;
        let mut tickets = parse_tickets(
            &self.config.instance_url,
            &Value::Array(rows),
            "change",
        );
        tickets.retain(|t| {
            t.actual_end
                .map(|e| e >= start && e <= now)
                .unwrap_or(false)
        });
        tickets.sort_by_key(|t| std::cmp::Reverse(t.actual_end));
        Ok((self.filter_scope(tickets), truncated))
    }

    async fn fetch_scheduled_today(
        &self,
        now: DateTime<Utc>,
        tz_name: &str,
    ) -> Result<(Vec<SnTicket>, bool)> {
        let (day_start, day_end) = local_day_bounds(now, tz_name);
        let query = format!(
            "start_date>={}^start_date<{}^state!=4",
            fmt_snow(day_start),
            fmt_snow(day_end)
        );
        let (rows, truncated) = self.get_paginated("change_request", &query, 10).await?;
        let mut tickets = parse_tickets(
            &self.config.instance_url,
            &Value::Array(rows),
            "change",
        );
        tickets.retain(|t| {
            let canceled = t.state.eq_ignore_ascii_case("canceled")
                || t.state.eq_ignore_ascii_case("cancelled")
                || t.state == "4";
            if canceled {
                return false;
            }
            t.planned_start
                .map(|s| s >= day_start && s < day_end)
                .unwrap_or(false)
        });
        tickets.sort_by_key(|t| t.planned_start);
        Ok((self.filter_scope(tickets), truncated))
    }

    async fn fetch_high_priority_incidents(&self) -> Result<(Vec<SnTicket>, bool)> {
        for p in &self.config.high_priorities {
            snow_query_value(p)?;
        }
        let pri_list = self.config.high_priorities.join(",");
        let query = if pri_list.is_empty() {
            "active=true".to_string()
        } else {
            format!("active=true^priorityIN{pri_list}")
        };
        let (rows, truncated) = self.get_paginated("incident", &query, 10).await?;
        let mut tickets = parse_tickets(
            &self.config.instance_url,
            &Value::Array(rows),
            "incident",
        );
        tickets.retain(|t| {
            let pri_ok = t
                .priority
                .as_ref()
                .map(|p| {
                    self.config
                        .high_priorities
                        .iter()
                        .any(|hp| hp.eq_ignore_ascii_case(p) || priority_label_match(hp, p))
                })
                .unwrap_or(false);
            let state_ok = !is_terminal_incident(&t.state)
                && (self.config.ongoing_incident_states.is_empty()
                    || self
                        .config
                        .ongoing_incident_states
                        .iter()
                        .any(|s| s.eq_ignore_ascii_case(&t.state)));
            pri_ok && state_ok
        });
        tickets.sort_by(|a, b| {
            let pa = priority_rank(a.priority.as_deref());
            let pb = priority_rank(b.priority.as_deref());
            pa.cmp(&pb).then_with(|| a.opened_at.cmp(&b.opened_at))
        });
        Ok((self.filter_scope(tickets), truncated))
    }

    fn filter_scope(&self, tickets: Vec<SnTicket>) -> Vec<SnTicket> {
        if self.config.operating_scope_services.is_empty()
            && self.config.operating_scope_assignment_groups.is_empty()
        {
            return tickets;
        }
        tickets
            .into_iter()
            .filter(|t| {
                let svc_ok = self.config.operating_scope_services.is_empty()
                    || t.service
                        .as_ref()
                        .map(|s| {
                            self.config
                                .operating_scope_services
                                .iter()
                                .any(|x| x.eq_ignore_ascii_case(s))
                        })
                        .unwrap_or(false);
                let grp_ok = self.config.operating_scope_assignment_groups.is_empty()
                    || t.assignment_group
                        .as_ref()
                        .map(|s| {
                            self.config
                                .operating_scope_assignment_groups
                                .iter()
                                .any(|x| x.eq_ignore_ascii_case(s))
                        })
                        .unwrap_or(false);
                // Within configured scope dimensions: match either when both set, else the set one.
                match (
                    self.config.operating_scope_services.is_empty(),
                    self.config.operating_scope_assignment_groups.is_empty(),
                ) {
                    (false, false) => svc_ok || grp_ok,
                    (false, true) => svc_ok,
                    (true, false) => grp_ok,
                    (true, true) => true,
                }
            })
            .collect()
    }

    /// INT-04: changes before an incident.
    pub async fn changes_before_incident(
        &self,
        incident: &SnTicket,
        lookback_hours: i64,
        now: DateTime<Utc>,
    ) -> Result<Value> {
        let (anchor, anchor_source) = match (incident.impact_start, incident.opened_at) {
            (Some(t), _) => (Some(t), Some("impact_start")),
            (None, Some(t)) => (Some(t), Some("opened_at_fallback")),
            (None, None) => (None, None),
        };

        let Some(anchor) = anchor else {
            return Ok(json!({
                "anchor": null,
                "anchor_source": null,
                "message": "Incident start unavailable.",
                "completed": [],
                "implementing_at_start": [],
            }));
        };
        let lookback_start = anchor - Duration::hours(lookback_hours);

        // Never run an unscoped change query: it would return every change in the window.
        if let Some(message) = changes_scope_gap(incident) {
            return Ok(scope_unavailable_result(anchor, anchor_source, message));
        }
        let query = build_changes_before_query(incident, lookback_start, anchor)?;

        let mut coverage_status = "complete".to_string();
        let mut rows = match self.get_paginated("change_request", &query, 10).await {
            Ok((d, truncated)) => {
                if truncated {
                    add_partial_reason(&mut coverage_status, "partial_truncated");
                }
                d
            }
            Err(e) => {
                warn!("incident change lookup failed: {e}");
                return Ok(json!({
                    "anchor": anchor,
                    "anchor_source": anchor_source,
                    "coverage": "partial_or_denied",
                    "error": e.to_string(),
                    "completed": [],
                    "implementing_at_start": [],
                }));
            }
        };

        // Query affected-items table (task_ci) so affected CIs participate in same_resource matching
        // and partial coverage is surfaced when denied (INT-04 / AC-10).
        let mut affected_change_ids: HashSet<String> = HashSet::new();
        if let Some(ref ci) = incident.configuration_item_sys_id {
            if !ci.is_empty() {
                let affected_q = task_ci_query(ci)?;
                match self.get_paginated("task_ci", &affected_q, 5).await {
                    Ok((task_ci_rows, task_ci_truncated)) => {
                        if task_ci_truncated {
                            add_partial_reason(&mut coverage_status, "partial_truncated");
                        }
                        affected_change_ids = extract_task_ci_ids(&task_ci_rows);
                        if !affected_change_ids.is_empty() {
                            let existing_ids: HashSet<String> = rows
                                .iter()
                                .filter_map(|r| {
                                    r.get("sys_id").and_then(|v| v.as_str()).map(String::from)
                                })
                                .collect();
                            let missing: Vec<String> = affected_change_ids
                                .iter()
                                .filter(|id| !existing_ids.contains(*id))
                                // Only well-formed sys_ids may enter the IN list.
                                .filter(|id| validate_sys_id(id).is_ok())
                                .cloned()
                                .collect();
                            for chunk in missing.chunks(50) {
                                let id_query = format!("sys_idIN{}", chunk.join(","));
                                match self.get_paginated("change_request", &id_query, 2).await {
                                    Ok((extra, _)) => rows.extend(extra),
                                    Err(e) => {
                                        warn!("affected-item change_request fetch failed: {e}");
                                        add_partial_reason(
                                            &mut coverage_status,
                                            "partial_affected_items_unavailable",
                                        );
                                    }
                                }
                            }
                        }
                    }
                    Err(e) => {
                        warn!("affected-item (task_ci) lookup denied or unavailable: {e}");
                        add_partial_reason(
                            &mut coverage_status,
                            "partial_affected_items_unavailable",
                        );
                    }
                }
            }
        }

        let tickets = self.filter_scope(dedupe_tickets(parse_tickets(
            &self.config.instance_url,
            &Value::Array(rows),
            "change",
        )));
        let _ = now;
        Ok(classify_changes_before_incident_with_affected(
            incident,
            &tickets,
            &affected_change_ids,
            anchor,
            anchor_source,
            lookback_hours,
            self.config
                .operations_timezone
                .clone()
                .unwrap_or_else(local_tz_name),
            &coverage_status,
        ))
    }
}

/// Pure INT-04 matcher for fixture tests (AC-10).
pub fn classify_changes_before_incident(
    incident: &SnTicket,
    tickets: &[SnTicket],
    anchor: DateTime<Utc>,
    anchor_source: Option<&str>,
    lookback_hours: i64,
    timezone: String,
) -> Value {
    let empty = HashSet::new();
    classify_changes_before_incident_with_affected(
        incident,
        tickets,
        &empty,
        anchor,
        anchor_source,
        lookback_hours,
        timezone,
        "complete",
    )
}

#[allow(clippy::too_many_arguments)]
fn classify_changes_before_incident_with_affected(
    incident: &SnTicket,
    tickets: &[SnTicket],
    affected_change_ids: &HashSet<String>,
    anchor: DateTime<Utc>,
    anchor_source: Option<&str>,
    lookback_hours: i64,
    timezone: String,
    coverage_status: &str,
) -> Value {
    let lookback_start = anchor - Duration::hours(lookback_hours);
    let mut completed: Vec<IncidentChangeMatch> = Vec::new();
    let mut overlapping: Vec<IncidentChangeMatch> = Vec::new();
    let mut seen = HashSet::new();

    for chg in tickets {
        if chg.actual_end.is_none() && chg.actual_start.is_none() {
            continue;
        }

        let mut reasons = Vec::new();
        if same_resource(incident, chg) || affected_change_ids.contains(&chg.sys_id) {
            reasons.push("same_resource".into());
        }
        if same_service(incident, chg) {
            reasons.push("same_service".into());
        }
        if reasons.is_empty() {
            continue;
        }

        let make_match = |kind: &str, reasons: &[String]| IncidentChangeMatch {
            elapsed_to_incident: chg
                .actual_end
                .map(|e| format!("{}s", (anchor - e).num_seconds())),
            change: chg.clone(),
            reasons: reasons.to_vec(),
            match_kind: kind.into(),
        };

        if let Some(end) = chg.actual_end {
            if end >= lookback_start && end < anchor {
                if seen.insert(chg.sys_id.clone()) {
                    completed.push(make_match("completed", &reasons));
                } else if let Some(existing) =
                    completed.iter_mut().find(|m| m.change.sys_id == chg.sys_id)
                {
                    for r in &reasons {
                        if !existing.reasons.contains(r) {
                            existing.reasons.push(r.clone());
                        }
                    }
                }
            }
        }

        let overlap = match (chg.actual_start, chg.actual_end) {
            (Some(start), Some(end)) => start < anchor && end >= anchor,
            (Some(start), None) => {
                start < anchor
                    && chg
                        .implementation_outcome
                        .as_deref()
                        .map(|s| s.to_ascii_lowercase().contains("progress"))
                        .unwrap_or(false)
            }
            _ => false,
        };
        if overlap {
            let in_completed = completed.iter().position(|m| m.change.sys_id == chg.sys_id);
            let in_overlapping = overlapping.iter().any(|m| m.change.sys_id == chg.sys_id);
            if let Some(idx) = in_completed {
                if !completed[idx].reasons.iter().any(|r| r == "overlap") {
                    completed[idx].reasons.push("overlap".into());
                }
                if !in_overlapping {
                    let mut m = completed[idx].clone();
                    m.match_kind = "implementing_at_start".into();
                    overlapping.push(m);
                }
            } else if let Some(idx) = overlapping
                .iter()
                .position(|m| m.change.sys_id == chg.sys_id)
            {
                if !overlapping[idx].reasons.iter().any(|r| r == "overlap") {
                    overlapping[idx].reasons.push("overlap".into());
                }
            } else {
                overlapping.push(make_match("implementing_at_start", &reasons));
            }
        }
    }

    completed.sort_by_key(|a| std::cmp::Reverse(a.change.actual_end));

    json!({
        "anchor": anchor,
        "anchor_source": anchor_source,
        "timezone": timezone,
        "lookback_hours": lookback_hours,
        "completed": completed,
        "implementing_at_start": overlapping,
        "coverage": coverage_status,
        "message": if completed.is_empty() && overlapping.is_empty() {
            "No matching changes"
        } else {
            ""
        }
    })
}

/// Record a partial-coverage reason without dropping an earlier one: the first reason keeps
/// its name, later distinct reasons are appended with `+`.
fn add_partial_reason(status: &mut String, reason: &str) {
    if status == "complete" {
        *status = reason.to_string();
    } else if !status.split('+').any(|r| r == reason) {
        status.push('+');
        status.push_str(reason);
    }
}

/// Why a scoped change query cannot be built for this incident, or None when it can.
/// A cached incident may name a CI or service without carrying its sys_id (rows cached before
/// the sys_id fields existed); the display name is never a safe query value.
fn changes_scope_gap(incident: &SnTicket) -> Option<&'static str> {
    let named = |v: &Option<String>| v.as_deref().is_some_and(|s| !s.is_empty());
    let has_id = |v: &Option<String>| v.as_deref().is_some_and(|s| !s.is_empty());
    let ci_missing = named(&incident.configuration_item) && !has_id(&incident.configuration_item_sys_id);
    let svc_missing = named(&incident.service) && !has_id(&incident.service_sys_id);
    if ci_missing || svc_missing {
        return Some("CI id unavailable, refresh queues");
    }
    if !has_id(&incident.configuration_item_sys_id) && !has_id(&incident.service_sys_id) {
        return Some("Incident names no CI or service, so changes cannot be scoped.");
    }
    None
}

fn scope_unavailable_result(
    anchor: DateTime<Utc>,
    anchor_source: Option<&str>,
    message: &str,
) -> Value {
    json!({
        "anchor": anchor,
        "anchor_source": anchor_source,
        "coverage": "partial_ci_id_unavailable",
        "message": message,
        "completed": [],
        "implementing_at_start": [],
    })
}

fn build_changes_before_query(
    incident: &SnTicket,
    lookback_start: DateTime<Utc>,
    anchor: DateTime<Utc>,
) -> Result<String> {
    // Reference fields are matched by sys_id, never by display name (M12).
    let mut scope_clauses = Vec::new();
    if let Some(ref ci) = incident.configuration_item_sys_id {
        scope_clauses.push(format!("cmdb_ci={}", validate_sys_id(ci)?));
    }
    if let Some(ref svc) = incident.service_sys_id {
        scope_clauses.push(format!("business_service={}", validate_sys_id(svc)?));
    }
    if scope_clauses.is_empty() {
        return Err(anyhow!("refusing an unscoped change query"));
    }
    let prefix = format!("{}^", scope_clauses.join("^OR"));
    let start_s = fmt_snow(lookback_start);
    let anchor_s = fmt_snow(anchor);
    // Repeat scope clauses on every ^NQ branch because ^NQ splits top-level OR queries in ServiceNow.
    Ok(format!(
        "{prefix}work_end>={start_s}^work_end<{anchor_s}^NQ{prefix}work_start<{anchor_s}^work_end>={anchor_s}^NQ{prefix}work_start<{anchor_s}^work_endISEMPTY"
    ))
}

fn extract_task_ci_ids(rows: &[Value]) -> HashSet<String> {
    rows.iter()
        .filter_map(|row| {
            let task = row.get("task")?;
            let id = match task {
                Value::Object(m) => m.get("value").and_then(|v| v.as_str()),
                Value::String(s) => Some(s.as_str()),
                _ => None,
            }?;
            if id.is_empty() {
                None
            } else {
                Some(id.to_string())
            }
        })
        .collect()
}

fn same_resource(inc: &SnTicket, chg: &SnTicket) -> bool {
    matches!(
        (&inc.configuration_item_sys_id, &chg.configuration_item_sys_id),
        (Some(a), Some(b)) if !a.is_empty() && a == b
    )
}

fn same_service(inc: &SnTicket, chg: &SnTicket) -> bool {
    matches!(
        (&inc.service, &chg.service),
        (Some(a), Some(b)) if !a.is_empty() && a.eq_ignore_ascii_case(b)
    )
}

fn parse_tickets(instance_url: &str, result: &Value, kind: &str) -> Vec<SnTicket> {
    let arr = result.as_array().cloned().unwrap_or_default();
    arr.into_iter()
        .filter_map(|row| {
            let sys_id = row.get("sys_id")?.as_str()?.to_string();
            let number = row
                .get("number")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let link = format!(
                "{}/{}",
                instance_url.trim_end_matches('/'),
                if kind == "incident" {
                    format!("incident.do?sys_id={sys_id}")
                } else {
                    format!("change_request.do?sys_id={sys_id}")
                }
            );
            Some(SnTicket {
                sys_id,
                number,
                short_description: row
                    .get("short_description")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string(),
                state: display_or_value(row.get("state")),
                priority: {
                    let s = display_or_value(row.get("priority"));
                    if s.is_empty() { None } else { Some(s) }
                },
                assignment_group: nested_display(row.get("assignment_group")),
                service: nested_display(row.get("business_service"))
                    .or_else(|| nested_display(row.get("service"))),
                configuration_item: nested_display(row.get("cmdb_ci")),
                configuration_item_sys_id: reference_sys_id(row.get("cmdb_ci")),
                service_sys_id: reference_sys_id(row.get("business_service"))
                    .or_else(|| reference_sys_id(row.get("service"))),
                planned_start: parse_snow_time(row.get("start_date")),
                planned_end: parse_snow_time(row.get("end_date")),
                actual_start: parse_snow_time(row.get("work_start")),
                actual_end: parse_snow_time(row.get("work_end")),
                opened_at: parse_snow_time(row.get("opened_at")),
                impact_start: parse_snow_time(row.get("u_impact_start"))
                    .or_else(|| parse_snow_time(row.get("impact_start"))),
                link,
                implementation_outcome: {
                    let s = display_or_value(
                        row.get("u_implementation_outcome")
                            .or_else(|| row.get("close_code")),
                    );
                    if s.is_empty() { None } else { Some(s) }
                },
            })
        })
        .collect()
}

fn display_or_value(v: Option<&Value>) -> String {
    match v {
        Some(Value::Object(m)) => m
            .get("display_value")
            .or_else(|| m.get("value"))
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string(),
        Some(Value::String(s)) => s.clone(),
        Some(Value::Number(n)) => n.to_string(),
        _ => String::new(),
    }
}

/// The raw reference value (a sys_id) of a reference field, if well-formed.
fn reference_sys_id(v: Option<&Value>) -> Option<String> {
    let raw = match v? {
        Value::Object(m) => m.get("value").and_then(|x| x.as_str())?,
        Value::String(s) => s.as_str(),
        _ => return None,
    };
    validate_sys_id(raw).ok().map(String::from)
}

fn nested_display(v: Option<&Value>) -> Option<String> {
    let s = display_or_value(v);
    if s.is_empty() {
        None
    } else {
        Some(s)
    }
}

fn parse_snow_time(v: Option<&Value>) -> Option<DateTime<Utc>> {
    let s = display_or_value(v);
    if s.is_empty() {
        return None;
    }
    DateTime::parse_from_rfc3339(&s)
        .ok()
        .map(|d| d.with_timezone(&Utc))
        .or_else(|| {
            chrono::NaiveDateTime::parse_from_str(&s, "%Y-%m-%d %H:%M:%S")
                .ok()
                .map(|n| Utc.from_utc_datetime(&n))
        })
}

fn fmt_snow(t: DateTime<Utc>) -> String {
    t.format("%Y-%m-%d %H:%M:%S").to_string()
}

fn dedupe_tickets(tickets: Vec<SnTicket>) -> Vec<SnTicket> {
    let mut seen = HashSet::new();
    tickets
        .into_iter()
        .filter(|t| seen.insert(t.sys_id.clone()))
        .collect()
}

fn is_terminal_incident(state: &str) -> bool {
    matches!(
        state.to_ascii_lowercase().as_str(),
        "resolved" | "closed" | "canceled" | "cancelled" | "6" | "7" | "8"
    )
}

fn priority_rank(p: Option<&str>) -> u8 {
    match p.unwrap_or("") {
        "1" | "p1" | "P1" | "Critical" => 0,
        "2" | "p2" | "P2" | "High" => 1,
        "3" | "p3" | "P3" => 2,
        _ => 9,
    }
}

fn priority_label_match(configured: &str, actual: &str) -> bool {
    let c = configured.to_ascii_lowercase();
    let a = actual.to_ascii_lowercase();
    c == a
        || (c == "1" && (a == "p1" || a == "critical"))
        || (c == "2" && (a == "p2" || a == "high"))
}

const TZ_FALLBACK: &str = "UTC (fallback)";

/// The machine's IANA zone name, or `"UTC (fallback)"` (with a warning) when it
/// cannot be read or chrono-tz does not know it. `local_day_bounds` treats an
/// unparseable name as UTC, so the label tells the operator which zone applied.
fn local_tz_name() -> String {
    tz_name_or_fallback(iana_time_zone::get_timezone().map_err(|e| e.to_string()))
}

fn tz_name_or_fallback(detected: std::result::Result<String, String>) -> String {
    match detected {
        Ok(name) if name.parse::<Tz>().is_ok() => name,
        Ok(name) => {
            warn!("system time zone {name:?} is not a known IANA zone; using UTC");
            TZ_FALLBACK.into()
        }
        Err(e) => {
            warn!("cannot read system time zone ({e}); using UTC");
            TZ_FALLBACK.into()
        }
    }
}

/// First valid instant of `day` in `tz`. When local 00:00 is skipped by a DST gap
/// (e.g. America/Havana), step forward a minute at a time to the first instant
/// that exists; a gap never lasts a whole day.
fn local_midnight(tz: Tz, day: NaiveDate) -> Option<DateTime<Utc>> {
    let midnight = day.and_time(NaiveTime::MIN);
    (0..=24 * 60).find_map(|m| {
        tz.from_local_datetime(&(midnight + Duration::minutes(m)))
            .earliest()
            .map(|d| d.with_timezone(&Utc))
    })
}

pub fn local_day_bounds(now: DateTime<Utc>, tz_name: &str) -> (DateTime<Utc>, DateTime<Utc>) {
    if let Ok(tz) = tz_name.parse::<Tz>() {
        let local = now.with_timezone(&tz);
        let day = local.date_naive();
        let next_day = day.succ_opt().unwrap_or(day);
        if let (Some(s), Some(e)) = (local_midnight(tz, day), local_midnight(tz, next_day)) {
            return (s, e);
        }
    }
    // Fallback: UTC midnight
    let day = now.date_naive();
    let start = Utc.from_utc_datetime(&day.and_time(NaiveTime::MIN));
    (start, start + Duration::days(1))
}

fn urlencoding_lite(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for &b in s.as_bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char);
            }
            _ => {
                out.push_str(&format!("%{b:02X}"));
            }
        }
    }
    out
}

/// Pure queue membership helpers for AC-09 clock-frozen tests.
pub fn is_executed_in_last_48h(
    actual_end: Option<DateTime<Utc>>,
    refresh: DateTime<Utc>,
) -> bool {
    match actual_end {
        Some(end) => {
            let start = refresh - Duration::hours(48);
            end >= start && end <= refresh
        }
        None => false,
    }
}

pub fn is_scheduled_today(
    planned_start: Option<DateTime<Utc>>,
    state: &str,
    refresh: DateTime<Utc>,
    tz_name: &str,
) -> bool {
    if state.eq_ignore_ascii_case("canceled") || state.eq_ignore_ascii_case("cancelled") {
        return false;
    }
    let (day_start, day_end) = local_day_bounds(refresh, tz_name);
    planned_start
        .map(|s| s >= day_start && s < day_end)
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Timelike;

    #[test]
    fn ac09_48h_inclusive_boundary() {
        let refresh = Utc.with_ymd_and_hms(2026, 3, 8, 12, 0, 0).unwrap();
        let exact = refresh - Duration::hours(48);
        let earlier = exact - Duration::seconds(1);
        assert!(is_executed_in_last_48h(Some(exact), refresh));
        assert!(!is_executed_in_last_48h(Some(earlier), refresh));
        assert!(!is_executed_in_last_48h(None, refresh));
    }

    #[test]
    fn ac09_dst_midnight_bounds() {
        // US Central DST spring forward 2026-03-08 (23-hour day: CST UTC-6 -> CDT UTC-5)
        let refresh = Utc.with_ymd_and_hms(2026, 3, 8, 18, 0, 0).unwrap();
        let (start, end) = local_day_bounds(refresh, "America/Chicago");
        assert_eq!(start.hour(), 6); // 2026-03-08 00:00 CST = 06:00 UTC
        assert_eq!(end.hour(), 5); // 2026-03-09 00:00 CDT = 05:00 UTC
        assert_eq!((end - start).num_hours(), 23);

        // US Central DST fall back 2026-11-01 (25-hour day: CDT UTC-5 -> CST UTC-6)
        let fall = Utc.with_ymd_and_hms(2026, 11, 1, 18, 0, 0).unwrap();
        let (f_start, f_end) = local_day_bounds(fall, "America/Chicago");
        assert_eq!(f_start.hour(), 5); // 2026-11-01 00:00 CDT = 05:00 UTC
        assert_eq!(f_end.hour(), 6); // 2026-11-02 00:00 CST = 06:00 UTC
        assert_eq!((f_end - f_start).num_hours(), 25);

        let planned = start + Duration::hours(1);
        assert!(is_scheduled_today(Some(planned), "scheduled", refresh, "America/Chicago"));
        assert!(!is_scheduled_today(
            Some(start - Duration::seconds(1)),
            "scheduled",
            refresh,
            "America/Chicago"
        ));
        assert!(!is_scheduled_today(
            Some(end),
            "scheduled",
            refresh,
            "America/Chicago"
        ));
    }

    #[test]
    fn ac10_nq_query_repeats_scope_on_all_branches() {
        let anchor = Utc.with_ymd_and_hms(2026, 6, 10, 12, 0, 0).unwrap();
        let lookback_start = anchor - Duration::hours(48);
        let inc = SnTicket {
            sys_id: "inc-1".into(),
            number: "INC0001".into(),
            short_description: "Outage".into(),
            state: "In Progress".into(),
            priority: Some("1".into()),
            assignment_group: None,
            service: Some("payments".into()),
            configuration_item: Some("CI 123".into()),
            configuration_item_sys_id: Some(CI_A.into()),
            service_sys_id: Some(SVC_A.into()),
            planned_start: None,
            planned_end: None,
            actual_start: None,
            actual_end: None,
            opened_at: Some(anchor),
            impact_start: Some(anchor),
            link: String::new(),
            implementation_outcome: None,
        };
        let q = build_changes_before_query(&inc, lookback_start, anchor).unwrap();
        let branches: Vec<&str> = q.split("^NQ").collect();
        assert_eq!(branches.len(), 3);
        for branch in branches {
            assert!(
                branch.starts_with(&format!("cmdb_ci={CI_A}^ORbusiness_service={SVC_A}^")),
                "branch missing scope prefix: {branch}"
            );
        }
    }

    #[test]
    fn ac10_extract_task_ci_ids_handles_object_and_string() {
        let rows = vec![
            json!({ "task": { "value": "chg-1", "display_value": "CHG0001" } }),
            json!({ "task": "chg-2" }),
            json!({ "task": "" }),
        ];
        let ids = extract_task_ci_ids(&rows);
        assert!(ids.contains("chg-1"));
        assert!(ids.contains("chg-2"));
        assert_eq!(ids.len(), 2);
    }

    fn ticket(
        sys_id: &str,
        number: &str,
        ci: Option<&str>,
        service: Option<&str>,
        actual_start: Option<DateTime<Utc>>,
        actual_end: Option<DateTime<Utc>>,
    ) -> SnTicket {
        SnTicket {
            sys_id: sys_id.into(),
            number: number.into(),
            short_description: number.into(),
            state: "closed".into(),
            priority: None,
            assignment_group: None,
            service: service.map(|s| s.into()),
            configuration_item: ci.map(|s| s.into()),
            configuration_item_sys_id: ci.map(|s| s.into()),
            service_sys_id: None,
            planned_start: None,
            planned_end: None,
            actual_start,
            actual_end,
            opened_at: None,
            impact_start: None,
            link: format!("https://example.service-now.com/{number}"),
            implementation_outcome: None,
        }
    }

    #[test]
    fn ac10_same_resource_same_service_overlap_and_dedupe() {
        let impact = Utc.with_ymd_and_hms(2026, 6, 1, 12, 0, 0).unwrap();
        let incident = SnTicket {
            sys_id: "inc1".into(),
            number: "INC001".into(),
            short_description: "outage".into(),
            state: "2".into(),
            priority: Some("1".into()),
            assignment_group: None,
            service: Some("Payments".into()),
            configuration_item: Some("ci-app".into()),
            configuration_item_sys_id: Some("ci-app".into()),
            service_sys_id: None,
            planned_start: None,
            planned_end: None,
            actual_start: None,
            actual_end: None,
            opened_at: Some(impact + Duration::hours(2)),
            impact_start: Some(impact),
            link: "https://example.service-now.com/INC001".into(),
            implementation_outcome: None,
        };

        let same_ci = ticket(
            "chg-ci",
            "CHG001",
            Some("ci-app"),
            Some("Other"),
            Some(impact - Duration::hours(50)),
            Some(impact - Duration::hours(48)),
        );
        let same_svc = ticket(
            "chg-svc",
            "CHG002",
            Some("ci-other"),
            Some("Payments"),
            Some(impact - Duration::minutes(40)),
            Some(impact - Duration::minutes(20)),
        );
        let both = ticket(
            "chg-both",
            "CHG003",
            Some("ci-app"),
            Some("Payments"),
            Some(impact - Duration::hours(3)),
            Some(impact - Duration::hours(1)),
        );
        let overlapping = ticket(
            "chg-overlap",
            "CHG004",
            Some("ci-app"),
            None,
            Some(impact - Duration::hours(1)),
            Some(impact + Duration::minutes(30)),
        );
        let planned_only = SnTicket {
            planned_start: Some(impact - Duration::hours(2)),
            planned_end: Some(impact - Duration::hours(1)),
            ..ticket("chg-plan", "CHG005", Some("ci-app"), None, None, None)
        };
        let unrelated = ticket(
            "chg-x",
            "CHG006",
            Some("ci-x"),
            Some("Billing"),
            Some(impact - Duration::hours(2)),
            Some(impact - Duration::hours(1)),
        );

        let result = classify_changes_before_incident(
            &incident,
            &[
                same_ci,
                same_svc,
                both,
                overlapping,
                planned_only,
                unrelated,
            ],
            impact,
            Some("impact_start"),
            48,
            "UTC".into(),
        );

        let completed = result["completed"].as_array().unwrap();
        let implementing = result["implementing_at_start"].as_array().unwrap();

        assert!(completed.iter().any(|m| {
            m["change"]["number"] == "CHG001"
                && m["reasons"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|r| r == "same_resource")
        }));
        assert!(completed.iter().any(|m| {
            m["change"]["number"] == "CHG002"
                && m["reasons"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|r| r == "same_service")
        }));
        let both_row = completed
            .iter()
            .find(|m| m["change"]["number"] == "CHG003")
            .expect("both reasons");
        let reasons = both_row["reasons"].as_array().unwrap();
        assert!(reasons.iter().any(|r| r == "same_resource"));
        assert!(reasons.iter().any(|r| r == "same_service"));
        // Nearest completed first (CHG002 at -20m, then CHG003 at -1h, then CHG001 at -48h)
        assert_eq!(completed[0]["change"]["number"], "CHG002");
        assert_eq!(completed[1]["change"]["number"], "CHG003");

        assert!(implementing.iter().any(|m| m["change"]["number"] == "CHG004"));
        assert!(!completed.iter().any(|m| m["change"]["number"] == "CHG005"));
        assert!(!completed.iter().any(|m| m["change"]["number"] == "CHG006"));
        assert_eq!(result["anchor_source"], "impact_start");
    }

    #[test]
    fn ac10_opened_at_fallback_when_impact_missing() {
        let opened = Utc.with_ymd_and_hms(2026, 6, 1, 14, 0, 0).unwrap();
        let incident = SnTicket {
            sys_id: "inc2".into(),
            number: "INC002".into(),
            short_description: "outage".into(),
            state: "2".into(),
            priority: Some("1".into()),
            assignment_group: None,
            service: None,
            configuration_item: Some("ci-app".into()),
            configuration_item_sys_id: Some("ci-app".into()),
            service_sys_id: None,
            planned_start: None,
            planned_end: None,
            actual_start: None,
            actual_end: None,
            opened_at: Some(opened),
            impact_start: None,
            link: "https://example.service-now.com/INC002".into(),
            implementation_outcome: None,
        };
        let chg = ticket(
            "chg1",
            "CHG010",
            Some("ci-app"),
            None,
            Some(opened - Duration::hours(2)),
            Some(opened - Duration::hours(1)),
        );
        let result = classify_changes_before_incident(
            &incident,
            &[chg],
            opened,
            Some("opened_at_fallback"),
            48,
            "UTC".into(),
        );
        assert_eq!(result["anchor_source"], "opened_at_fallback");
        assert_eq!(result["completed"].as_array().unwrap().len(), 1);
    }

    const CI_A: &str = "0123456789abcdef0123456789abcdef";
    const CI_B: &str = "fedcba9876543210fedcba9876543210";
    const SVC_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    #[test]
    fn m12_validate_sys_id_accepts_only_32_lowercase_hex() {
        assert!(validate_sys_id(CI_A).is_ok());
        assert!(validate_sys_id("x&sysparm_limit=1").is_err());
        assert!(validate_sys_id("0123456789ABCDEF0123456789ABCDEF").is_err());
        assert!(validate_sys_id("0123456789abcdef0123456789abcde").is_err());
        assert!(validate_sys_id("0123456789abcdef0123456789abcdef0").is_err());
        assert!(validate_sys_id("").is_err());
    }

    #[test]
    fn m12_lookup_path_rejects_bad_sys_id_with_typed_error() {
        let err = lookup_changes_path("x&sysparm_limit=1").unwrap_err();
        assert!(err.downcast_ref::<InvalidSysId>().is_some());
        let ok = lookup_changes_path(CI_A).unwrap();
        assert!(ok.contains(&format!("cmdb_ci={CI_A}")));
        assert!(!ok.contains("cmdb_ci.sys_id"));
    }

    #[test]
    fn m12_snow_query_value_rejects_operators_and_newlines() {
        assert_eq!(snow_query_value("payments").unwrap(), "payments");
        assert!(snow_query_value("a^ORactive=true").is_err());
        assert!(snow_query_value("a\nb").is_err());
        assert!(snow_query_value("a\rb").is_err());
    }

    fn incident_with_refs(ci_name: &str, ci_id: Option<&str>, svc_name: &str, svc_id: Option<&str>) -> SnTicket {
        SnTicket {
            configuration_item_sys_id: ci_id.map(String::from),
            service_sys_id: svc_id.map(String::from),
            ..ticket("inc-x", "INC9", Some(ci_name), Some(svc_name), None, None)
        }
    }

    #[test]
    fn m12_changes_query_uses_sys_ids_not_display_names() {
        let anchor = Utc.with_ymd_and_hms(2026, 6, 10, 12, 0, 0).unwrap();
        let inc = incident_with_refs("Payments DB", Some(CI_A), "Payments", Some(SVC_A));
        let q = build_changes_before_query(&inc, anchor - Duration::hours(48), anchor).unwrap();
        assert!(q.contains(&format!("cmdb_ci={CI_A}^ORbusiness_service={SVC_A}^")), "{q}");
        assert!(!q.contains("Payments"), "{q}");
        // Without a sys_id there is no query at all (never a display name, never unscoped).
        let bare = incident_with_refs("Payments DB", None, "Payments", None);
        assert!(build_changes_before_query(&bare, anchor - Duration::hours(48), anchor).is_err());
    }

    // R3: an incident cached before the sys_id fields existed must not widen to every change.
    #[test]
    fn r3_missing_sys_id_is_reported_not_queried() {
        let legacy = incident_with_refs("Payments DB", None, "Payments", None);
        assert_eq!(changes_scope_gap(&legacy), Some("CI id unavailable, refresh queues"));
        // A CI sys_id alone does not cover a named service whose id is missing.
        let half = incident_with_refs("Payments DB", Some(CI_A), "Payments", None);
        assert_eq!(changes_scope_gap(&half), Some("CI id unavailable, refresh queues"));
        let ok = incident_with_refs("Payments DB", Some(CI_A), "Payments", Some(SVC_A));
        assert_eq!(changes_scope_gap(&ok), None);
        let anchor = Utc.with_ymd_and_hms(2026, 6, 10, 12, 0, 0).unwrap();
        let v = scope_unavailable_result(anchor, Some("impact_start"), "CI id unavailable, refresh queues");
        assert_eq!(v["coverage"], "partial_ci_id_unavailable");
        assert_eq!(v["completed"], json!([]));
        assert_eq!(v["message"], "CI id unavailable, refresh queues");
    }

    // R4: truncation and a later partial reason must both survive.
    #[test]
    fn r4_partial_reasons_accumulate() {
        let mut s = "complete".to_string();
        add_partial_reason(&mut s, "partial_truncated");
        assert_eq!(s, "partial_truncated");
        add_partial_reason(&mut s, "partial_affected_items_unavailable");
        assert_eq!(s, "partial_truncated+partial_affected_items_unavailable");
        add_partial_reason(&mut s, "partial_truncated");
        assert_eq!(s, "partial_truncated+partial_affected_items_unavailable");
    }

    #[test]
    fn m12_same_resource_compares_sys_ids() {
        let a = incident_with_refs("Same Name", Some(CI_A), "s", None);
        let b = incident_with_refs("Same Name", Some(CI_B), "s", None);
        let c = incident_with_refs("Other Name", Some(CI_A), "s", None);
        assert!(!same_resource(&a, &b), "same display name, different sys_id");
        assert!(same_resource(&a, &c), "same sys_id, different display name");
    }

    #[test]
    fn m12_task_ci_query_uses_sys_id() {
        let q = task_ci_query(CI_A).unwrap();
        assert_eq!(q, format!("ci_item={CI_A}"));
        assert!(task_ci_query("Payments DB").is_err());
    }

    #[test]
    fn m12_paginated_path_is_stably_ordered() {
        let p = paginated_path("change_request", "active=true", 400);
        assert!(p.contains("active%3Dtrue%5EORDERBYsys_id"), "{p}");
        assert!(p.ends_with("sysparm_limit=200&sysparm_offset=400"), "{p}");
    }

    #[test]
    fn m12_page_cap_sets_truncated() {
        assert!(hit_page_cap(200, 10, 10), "last allowed page still full");
        assert!(!hit_page_cap(199, 10, 10));
        assert!(!hit_page_cap(200, 3, 10), "stopped early is not truncation");
    }

    #[test]
    fn m13_local_tz_name_is_never_the_placeholder_local() {
        assert_ne!(local_tz_name(), "local");
    }

    #[test]
    fn m13_local_midnight_in_dst_gap_is_first_valid_instant() {
        // Havana springs forward at 2026-03-08 00:00 CST (UTC-5) -> 01:00 CDT (UTC-4),
        // so local 00:00 does not exist. The day starts at 01:00 CDT = 05:00 UTC and
        // the next local midnight (03-09 00:00 CDT) is 04:00 UTC.
        let refresh = Utc.with_ymd_and_hms(2026, 3, 8, 15, 0, 0).unwrap();
        let (start, end) = local_day_bounds(refresh, "America/Havana");
        assert_eq!(start, Utc.with_ymd_and_hms(2026, 3, 8, 5, 0, 0).unwrap());
        assert_eq!(end, Utc.with_ymd_and_hms(2026, 3, 9, 4, 0, 0).unwrap());
    }

    #[test]
    fn m13_tz_name_falls_back_to_labelled_utc() {
        assert_eq!(tz_name_or_fallback(Ok("Europe/London".into())), "Europe/London");
        assert_eq!(tz_name_or_fallback(Ok("Not/AZone".into())), "UTC (fallback)");
        assert_eq!(tz_name_or_fallback(Err("no tz".into())), "UTC (fallback)");
    }

    #[test]
    fn m12_queue_snapshot_truncated_defaults_false() {
        let snap: QueueSnapshot = serde_json::from_value(json!({
            "refresh_instant": "2026-06-10T12:00:00Z",
            "timezone": "UTC",
            "executed": [],
            "scheduled_today": [],
            "high_priority_incidents": [],
            "errors": {}
        }))
        .unwrap();
        assert!(!snap.truncated);
    }
}