import { Fragment, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import {
  api,
  InboxGroup,
  InboxResponse,
  InboxRow,
  isScanRunning,
  isStale,
  SCAN_RUNNING_MESSAGE,
} from "../api";

interface SubscriptionOption {
  subscription: {
    id: string;
    name: string;
    tenant_id: string;
    state: string;
  };
  decision: string;
}

interface DiscoveredSubscription {
  id: string;
  name: string;
  tenant_id: string;
  state: string;
}
import type { QueuesResponse, SavedView } from "../types";

export default function Inbox() {
  const [rows, setRows] = useState<InboxRow[]>([]);
  const [env, setEnv] = useState("prod");
  const [severity, setSeverity] = useState("");
  const [application, setApplication] = useState("");
  const [owner, setOwner] = useState("");
  const [groupBy, setGroupBy] = useState("");
  // Security-first default (AC-P6-1): hygiene findings only when asked for.
  const [includeHygiene, setIncludeHygiene] = useState(false);
  const [groups, setGroups] = useState<InboxGroup[]>([]);
  const [subscriptionId, setSubscriptionId] = useState(
    () => localStorage.getItem("estatetrace.subscription_id") || "",
  );
  const [subscriptions, setSubscriptions] = useState<DiscoveredSubscription[]>([]);
  const [views, setViews] = useState<SavedView[]>([]);
  const [viewName, setViewName] = useState("");
  const [queues, setQueues] = useState<QueuesResponse | null>(null);
  const [lastVisit, setLastVisit] = useState<string | null>(null);
  const [lastScanAt, setLastScanAt] = useState<string | null>(null);
  const [error, setError] = useState("");
  const [ask, setAsk] = useState("");
  const [answer, setAnswer] = useState<unknown>(null);
  const [askBusy, setAskBusy] = useState(false);
  const [refreshBusy, setRefreshBusy] = useState(false);
  const [scanBusy, setScanBusy] = useState(false);
  const [actionMsg, setActionMsg] = useState("");

  async function loadSubscriptions() {
    const data = await api<{ subscriptions: DiscoveredSubscription[] }>("/subscriptions");
    setSubscriptions(data.subscriptions || []);
  }

  async function refreshSubscriptions() {
    setRefreshBusy(true);
    setActionMsg("Discovering Azure subscriptions…");
    try {
      const result = await api<{ tenants: number; subscriptions: number }>(
        "/azure/refresh",
        {
          method: "POST",
          body: "{}",
        },
      );
      await loadSubscriptions();
      setActionMsg(
        `Found ${result.subscriptions} subscription(s) in ${result.tenants} tenant(s).`,
      );
      setError("");
    } catch (e: unknown) {
      const message = e instanceof Error ? e.message : String(e);
      setActionMsg("");
      setError(`Azure discovery failed: ${message}`);
    } finally {
      setRefreshBusy(false);
    }
  }

  async function load() {
    try {
      const params = new URLSearchParams();
      if (env) params.set("environment", env);
      if (severity) params.set("severity", severity);
      if (subscriptionId.trim()) {
        params.set("subscription_id", subscriptionId.trim());
      }
      if (application.trim()) params.set("application", application.trim());
      if (owner.trim()) params.set("owner", owner.trim());
      if (groupBy) params.set("group_by", groupBy);
      params.set("lane", includeHygiene ? "all" : "security");
      const q = params.toString() ? `?${params}` : "";
      const data = await api<InboxResponse>(`/inbox${q}`);
      setRows(data.rows || []);
      setGroups(data.groups || []);
      setLastVisit(data.last_visit ?? null);
      setLastScanAt(data.last_scan_at ?? null);
      setError("");
    } catch (e: unknown) {
      setError(e instanceof Error ? e.message : String(e));
    }
  }

  useEffect(() => {
    loadSubscriptions();
  }, []);

  useEffect(() => {
    if (subscriptionId) {
      localStorage.setItem("estatetrace.subscription_id", subscriptionId);
    } else {
      localStorage.removeItem("estatetrace.subscription_id");
    }
  }, [subscriptionId]);

  useEffect(() => {
    load();
  }, [env, severity, subscriptionId, groupBy, includeHygiene]);

  useEffect(() => {
    api<{ views: SavedView[] }>("/views")
      .then((d) => setViews(d.views || []))
      .catch(() => {});
    api<QueuesResponse>("/connectors/servicenow/queues")
      .then(setQueues)
      .catch(() => {});
  }, []);

  const sinceCount = rows.filter((r) => r.since_last_visit).length;

  async function saveCurrentView() {
    if (!viewName.trim()) return;
    await api("/views", {
      method: "POST",
      body: JSON.stringify({
        id: "",
        name: viewName.trim(),
        filter: {
          environment: env || null,
          severity: severity || null,
          subscription_id: subscriptionId.trim() || null,
          tracked_resources_only: true,
        },
        group_by: groupBy || null,
        sort_by: "severity",
        updated_at: new Date().toISOString(),
      }),
    });
    setViewName("");
    const d = await api<{ views: SavedView[] }>("/views");
    setViews(d.views || []);
  }

  function applySavedView(v: SavedView) {
    setEnv(v.filter.environment ?? "");
    setSeverity(v.filter.severity ?? "");
    setSubscriptionId(v.filter.subscription_id ?? "");
    setGroupBy(
      v.group_by === "subscription" ||
        v.group_by === "owner" ||
        v.group_by === "application"
        ? v.group_by
        : "",
    );
  }

  async function askAboutView() {
    setAskBusy(true);
    try {
      const data = await api("/connectors/chat/ask", {
        method: "POST",
        body: JSON.stringify({
          question: ask,
          environment: env || null,
          severity: severity || null,
          subscription_id: subscriptionId.trim() || null,
          include_ticket_notes: false,
        }),
      });
      setAnswer(data);
    } catch (e: unknown) {
      setAnswer({
        error: e instanceof Error ? e.message : String(e),
        gaps: ["chat unavailable or not configured"],
      });
    } finally {
      setAskBusy(false);
    }
  }

  async function runScan() {
    setScanBusy(true);
    setActionMsg("Starting scan…");
    try {
      await api("/scan", {
        method: "POST",
        body: JSON.stringify(
          subscriptionId
            ? { subscription_ids: [subscriptionId] }
            : { subscription_ids: null },
        ),
      });
      setActionMsg(
        subscriptionId
          ? "Selected subscription scan started."
          : "Azure scan started.",
      );
      window.setTimeout(() => {
        load();
        setActionMsg(
          subscriptionId
            ? "Selected subscription scan completed or is still updating."
            : "Azure scan completed or is still updating.",
        );
      }, 3000);
    } catch (e: unknown) {
      const message = e instanceof Error ? e.message : String(e);
      setActionMsg("");
      setError(
        isScanRunning(e)
          ? SCAN_RUNNING_MESSAGE
          : `Scan failed to start: ${message}`,
      );
    } finally {
      setScanBusy(false);
    }
  }
  const hasSnowData =
    queues &&
    ((queues.executed?.length || 0) > 0 ||
      (queues.scheduled_today?.length || 0) > 0 ||
      (queues.high_priority_incidents?.length || 0) > 0);

  return (
    <div>
      {hasSnowData && queues && (
        <div className="grid-3" style={{ marginBottom: "1rem" }}>
          <Link to="/operations" className="panel" style={{ marginBottom: 0 }}>
            <div className="muted">Changes executed (48h)</div>
            <div className="stat">{queues.executed.length}</div>
          </Link>
          <Link to="/operations" className="panel" style={{ marginBottom: 0 }}>
            <div className="muted">Changes scheduled today</div>
            <div className="stat">{queues.scheduled_today.length}</div>
          </Link>
          <Link to="/operations" className="panel" style={{ marginBottom: 0 }}>
            <div className="muted">Ongoing P1/P2 incidents</div>
            <div className="stat" style={{ color: "var(--et-fail)" }}>
              {queues.high_priority_incidents.length}
            </div>
          </Link>
        </div>
      )}

      <div className="toolbar">
        <label>
          Environment
          <select value={env} onChange={(e) => setEnv(e.target.value)}>
            <option value="prod">Prod</option>
            <option value="nonprod">Non-prod</option>
            <option value="dev">Dev</option>
            <option value="sandbox">Sandbox</option>
            <option value="">All</option>
          </select>
        </label>
        <label>
          Severity
          <select
            value={severity}
            onChange={(e) => setSeverity(e.target.value)}
          >
            <option value="">All</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
          </select>
        </label>
        <label>
          Subscription
          <select
            value={subscriptionId}
            onChange={(e) => setSubscriptionId(e.target.value)}
          >
            <option value="">All subscriptions</option>
            {subscriptions
              .filter((sub) => sub.state !== "Disabled")
              .map((sub) => (
                <option key={sub.id} value={sub.id}>
                  {sub.name}
                </option>
              ))}
          </select>
        </label>
        <label>
          Application
          <input
            value={application}
            placeholder="any"
            onChange={(e) => setApplication(e.target.value)}
            onKeyDown={(e) => e.key === "Enter" && load()}
            onBlur={load}
          />
        </label>
        <label>
          Owner
          <input
            value={owner}
            placeholder="any"
            onChange={(e) => setOwner(e.target.value)}
            onKeyDown={(e) => e.key === "Enter" && load()}
            onBlur={load}
          />
        </label>
        <label>
          Group by
          <select value={groupBy} onChange={(e) => setGroupBy(e.target.value)}>
            <option value="">None</option>
            <option value="subscription">Subscription</option>
            <option value="owner">Owner</option>
            <option value="application">Application</option>
          </select>
        </label>
        <label
          title="Tag and metadata hygiene findings are hidden by default so security findings lead."
          style={{ display: "flex", alignItems: "center", gap: "0.35rem" }}
        >
          <input
            type="checkbox"
            style={{ width: "auto" }}
            checked={includeHygiene}
            onChange={(e) => setIncludeHygiene(e.target.checked)}
          />
          Include hygiene findings
        </label>
        <button
          className="secondary"
          onClick={refreshSubscriptions}
          disabled={refreshBusy}
        >
          {refreshBusy ? "Refreshing Azure…" : "Refresh Azure subscriptions"}
        </button>
        <button onClick={load} disabled={scanBusy || refreshBusy}>
          Refresh inbox
        </button>
        <button
          className="secondary"
          onClick={runScan}
          disabled={scanBusy || refreshBusy}
        >
          {scanBusy
            ? "Starting scan…"
            : subscriptionId
            ? "Scan selected subscription"
            : "Run scan"}
        </button>
      </div>

      <div className="toolbar" style={{ marginTop: "-0.25rem" }}>
        {views.length > 0 && (
          <select
            style={{ maxWidth: 220 }}
            defaultValue=""
            onChange={(e) => {
              const found = views.find((v) => v.id === e.target.value);
              if (found) applySavedView(found);
            }}
          >
            <option value="">Saved views ({views.length})…</option>
            {views.map((v) => (
              <option key={v.id} value={v.id}>
                {v.name}
              </option>
            ))}
          </select>
        )}
        <input
          style={{ maxWidth: 200 }}
          placeholder="Save view as…"
          value={viewName}
          onChange={(e) => setViewName(e.target.value)}
        />
        <button
          className="secondary"
          disabled={!viewName.trim()}
          onClick={saveCurrentView}
        >
          Save view
        </button>
      </div>

      <div className="muted" style={{ marginBottom: "0.75rem" }}>
        {lastVisit
          ? `${sinceCount} change(s) since last visit (${lastVisit})`
          : "First visit — all rows marked since last visit"}
      </div>

      {error && <div className="panel">{error}</div>}
      {actionMsg && <div className="panel muted">{actionMsg}</div>}

      <table>
        <thead>
          <tr>
            <th>When</th>
            <th>Resource</th>
            <th>Change</th>
            <th>Environment</th>
            <th>Triage</th>
          </tr>
        </thead>
        <tbody>
          {rows.map((r, i) => (
            <Fragment key={r.change?.id ?? i}>
            {groupBy &&
              (i === 0 || rows[i - 1].group_key !== r.group_key) && (
                <tr className="group-header">
                  <td colSpan={5}>
                    <strong>{r.group_key || `No ${groupBy}`}</strong>{" "}
                    <span className="muted">
                      {groups.find((g) => (g.key ?? null) === (r.group_key ?? null))
                        ?.count ?? ""}{" "}
                      row(s)
                    </span>
                  </td>
                </tr>
              )}
            <tr>
              <td>
                <div>{r.change?.times?.observation_time}</div>
                <div className="muted">
                  {r.change?.times?.event_time || "—"}
                </div>
                {r.since_last_visit && (
                  <span className="badge since">Since last visit</span>
                )}
              </td>
              <td>
                <Link
                  to={`/resources/${encodeURIComponent(r.change?.resource_id || "")}`}
                >
                  {r.resource?.name || r.change?.resource_id}
                </Link>
                <div className="muted">{r.resource?.resource_type}</div>
              </td>
              <td>{r.change?.label}</td>
              <td>
                <span
                  className={`badge ${r.classification?.environment || ""}`}
                >
                  {r.classification?.environment}
                </span>
                <div className="muted">{r.classification?.reason}</div>
                {r.classification?.conflicting && (
                  <span className="badge unknown" title="Matching rules disagree; the highest priority wins">
                    Conflicting rules
                  </span>
                )}
                {r.classification?.missing_tag && (
                  <span className="badge unknown" title="Resource has no Environment tag">
                    Missing env tag
                  </span>
                )}
                {(r.ownership?.application || r.ownership?.owner) && (
                  <div className="muted">
                    {[r.ownership?.application, r.ownership?.owner]
                      .filter(Boolean)
                      .join(" · ")}
                    {r.ownership?.from_resource_group ? " (from resource group)" : ""}
                  </div>
                )}
              </td>
              <td>
                {r.triage ? (
                  <>
                    <span className={`badge ${r.triage.state}`}>
                      {r.triage.state}
                    </span>
                    {r.finding && (
                      <span className="muted"> {r.finding.control_id}</span>
                    )}
                    <div className="muted">{r.triage.reason}</div>
                    {r.disposition && (
                      <div className="muted">
                        {r.disposition.disposition}
                        {r.disposition.owner
                          ? ` · ${r.disposition.owner}`
                          : ""}
                      </div>
                    )}
                    {/* Triage per control: a pass on one never hides a fail on another. */}
                    {(r.findings || []).length > 1 && (
                      <div className="finding-list">
                        {(r.findings || []).map(({ finding: f, triage: t }) => (
                          <div key={f.id} className="muted">
                            {f.control_id}:{" "}
                            <span className={`badge ${t.state}`}>{t.state}</span>
                            {isStale(f, lastScanAt) && (
                              <span
                                className="badge stale"
                                title={`Last evaluated ${f.last_evaluated_at}, before the last scan`}
                              >
                                stale
                              </span>
                            )}
                          </div>
                        ))}
                      </div>
                    )}
                    {r.finding && isStale(r.finding, lastScanAt) && (
                      <span
                        className="badge stale"
                        title={`Last evaluated ${r.finding.last_evaluated_at}, before the last scan`}
                      >
                        stale
                      </span>
                    )}
                  </>
                ) : (
                  "—"
                )}
              </td>
            </tr>
            </Fragment>
          ))}
          {!rows.length && (
            <tr>
              <td colSpan={5} className="muted">
                No production changes yet. Refresh Azure scope, track a
                subscription, and run a scan.
              </td>
            </tr>
          )}
        </tbody>
      </table>

      <div className="panel" style={{ marginTop: "1.25rem" }}>
        <strong>Ask about this view</strong>
        <div className="muted" style={{ marginBottom: "0.5rem" }}>
          Uses current inbox filters. Ticket notes stay opt-in (off).
        </div>
        <textarea
          rows={3}
          value={ask}
          onChange={(e) => setAsk(e.target.value)}
          placeholder="How many actionable findings are in this view?"
        />
        <div className="toolbar">
          <button disabled={!ask.trim() || askBusy} onClick={askAboutView}>
            {askBusy ? "Asking…" : "Ask"}
          </button>
        </div>
        {answer != null && (
          <div className="pre">{JSON.stringify(answer, null, 2)}</div>
        )}
      </div>
    </div>
  );
}
