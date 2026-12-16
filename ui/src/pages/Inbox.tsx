import { useEffect, useMemo, useState } from "react";
import { Link } from "react-router-dom";
import { api, InboxResponse, InboxRow } from "../api";
import type { QueuesResponse, SavedView } from "../types";

export default function Inbox() {
  const [rows, setRows] = useState<InboxRow[]>([]);
  const [env, setEnv] = useState("prod");
  const [severity, setSeverity] = useState("");
  const [subscriptionId, setSubscriptionId] = useState("");
  const [groupBy, setGroupBy] = useState<"none" | "subscription" | "environment">("none");
  const [views, setViews] = useState<SavedView[]>([]);
  const [viewName, setViewName] = useState("");
  const [queues, setQueues] = useState<QueuesResponse | null>(null);
  const [lastVisit, setLastVisit] = useState<string | null>(null);
  const [error, setError] = useState("");
  const [ask, setAsk] = useState("");
  const [answer, setAnswer] = useState<unknown>(null);
  const [askBusy, setAskBusy] = useState(false);

  async function load() {
    try {
      const params = new URLSearchParams();
      if (env) params.set("environment", env);
      if (severity) params.set("severity", severity);
      if (subscriptionId.trim()) {
        params.set("subscription_id", subscriptionId.trim());
      }
      const q = params.toString() ? `?${params}` : "";
      const data = await api<InboxResponse>(`/inbox${q}`);
      setRows(data.rows || []);
      setLastVisit(data.last_visit ?? null);
      setError("");
    } catch (e: unknown) {
      setError(e instanceof Error ? e.message : String(e));
    }
  }

  useEffect(() => {
    load();
  }, [env, severity, subscriptionId]);

  useEffect(() => {
    api<{ views: SavedView[] }>("/views")
      .then((d) => setViews(d.views || []))
      .catch(() => {});
    api<QueuesResponse>("/connectors/servicenow/queues")
      .then(setQueues)
      .catch(() => {});
  }, []);

  const sinceCount = rows.filter((r) => r.since_last_visit).length;

  const grouped = useMemo(() => {
    if (groupBy === "none") return [["All changes", rows] as const];
    const map = new Map<string, InboxRow[]>();
    for (const r of rows) {
      const key =
        groupBy === "subscription"
          ? r.change?.subscription_id || r.resource?.subscription_id || "unknown"
          : r.classification?.environment || "unknown";
      const list = map.get(key) || [];
      list.push(r);
      map.set(key, list);
    }
    return Array.from(map.entries());
  }, [rows, groupBy]);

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
        group_by: groupBy === "none" ? null : groupBy,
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
    if (v.group_by === "subscription" || v.group_by === "environment") {
      setGroupBy(v.group_by);
    } else {
      setGroupBy("none");
    }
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
          Group by
          <select
            value={groupBy}
            onChange={(e) =>
              setGroupBy(e.target.value as "none" | "subscription" | "environment")
            }
          >
            <option value="none">None</option>
            <option value="subscription">Subscription</option>
            <option value="environment">Environment</option>
          </select>
        </label>
        <label>
          Subscription ID
          <input
            placeholder="Paste subscription GUID"
            value={subscriptionId}
            onChange={(e) => setSubscriptionId(e.target.value)}
          />
        </label>
        <button onClick={load}>Refresh</button>
        <button
          className="secondary"
          onClick={async () => {
            await api("/scan", { method: "POST", body: "{}" });
            setTimeout(load, 1500);
          }}
        >
          Run scan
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

      {grouped.map(([groupLabel, groupRows]) => (
        <div key={groupLabel} style={{ marginBottom: "1rem" }}>
          {groupBy !== "none" && (
            <div style={{ fontWeight: 600, marginBottom: "0.35rem" }}>
              {groupLabel} ({groupRows.length})
            </div>
          )}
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
              {groupRows.map((r) => (
                <tr key={r.change?.id}>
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
                  </td>
                  <td>
                    {r.triage ? (
                      <>
                        <span className={`badge ${r.triage.state}`}>
                          {r.triage.state}
                        </span>
                        <div className="muted">{r.triage.reason}</div>
                        {r.disposition && (
                          <div className="muted">
                            {r.disposition.disposition}
                            {r.disposition.owner
                              ? ` · ${r.disposition.owner}`
                              : ""}
                          </div>
                        )}
                      </>
                    ) : r.evaluation ? (
                      <span className={`badge ${r.evaluation.outcome}`}>
                        {r.evaluation.outcome}
                      </span>
                    ) : (
                      "—"
                    )}
                  </td>
                </tr>
              ))}
              {!groupRows.length && (
                <tr>
                  <td colSpan={5} className="muted">
                    No production changes yet. Refresh Azure scope, track a
                    subscription, and run a scan.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      ))}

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
