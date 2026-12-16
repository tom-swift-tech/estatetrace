import { useEffect, useMemo, useState } from "react";
import { Link } from "react-router-dom";
import { api } from "../api";
import type {
  ChatAskResponse,
  InboxResponse,
  InboxRow,
  QueuesResponse,
  SavedView,
} from "../types";

export default function Inbox() {
  const [rows, setRows] = useState<InboxRow[]>([]);
  const [lastVisit, setLastVisit] = useState<string | null>(null);
  const [env, setEnv] = useState("prod");
  const [severity, setSeverity] = useState("");
  const [search, setSearch] = useState("");
  const [groupBy, setGroupBy] = useState<"none" | "subscription" | "environment">("none");
  const [views, setViews] = useState<SavedView[]>([]);
  const [viewName, setViewName] = useState("");
  const [queues, setQueues] = useState<QueuesResponse | null>(null);
  const [showAsk, setShowAsk] = useState(false);
  const [question, setQuestion] = useState("");
  const [chatResp, setChatResp] = useState<ChatAskResponse | null>(null);
  const [chatLoading, setChatLoading] = useState(false);
  const [error, setError] = useState("");

  async function load() {
    try {
      const params = new URLSearchParams();
      if (env) params.set("environment", env);
      if (severity) params.set("severity", severity);
      const q = params.toString() ? `?${params.toString()}` : "";
      const data = await api<InboxResponse>(`/inbox${q}`);
      setRows(data.rows || []);
      setLastVisit(data.last_visit);
      setError("");
    } catch (e: unknown) {
      setError(e instanceof Error ? e.message : String(e));
    }
  }

  useEffect(() => {
    load();
  }, [env, severity]);

  useEffect(() => {
    api<{ views: SavedView[] }>("/views")
      .then((d) => setViews(d.views || []))
      .catch(() => {});
    api<QueuesResponse>("/connectors/servicenow/queues")
      .then(setQueues)
      .catch(() => {});
  }, []);

  const filteredRows = useMemo(() => {
    if (!search.trim()) return rows;
    const needle = search.toLowerCase();
    return rows.filter(
      (r) =>
        (r.resource?.name || "").toLowerCase().includes(needle) ||
        r.change.resource_id.toLowerCase().includes(needle) ||
        (r.resource?.resource_type || "").toLowerCase().includes(needle) ||
        r.change.label.toLowerCase().includes(needle),
    );
  }, [rows, search]);

  const grouped = useMemo(() => {
    if (groupBy === "none") return [["All changes", filteredRows] as const];
    const map = new Map<string, InboxRow[]>();
    for (const r of filteredRows) {
      const key =
        groupBy === "subscription"
          ? r.change.subscription_id
          : r.classification?.environment || "unknown";
      const list = map.get(key) || [];
      list.push(r);
      map.set(key, list);
    }
    return Array.from(map.entries());
  }, [filteredRows, groupBy]);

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
    if (v.group_by === "subscription" || v.group_by === "environment") {
      setGroupBy(v.group_by);
    } else {
      setGroupBy("none");
    }
  }

  async function askAboutView() {
    if (!question.trim()) return;
    setChatLoading(true);
    try {
      const resp = await api<ChatAskResponse>("/connectors/chat/ask", {
        method: "POST",
        body: JSON.stringify({
          question: question.trim(),
          environment: env || null,
          include_ticket_notes: false,
        }),
      });
      setChatResp(resp);
    } catch (e: unknown) {
      setChatResp({
        error:
          e instanceof Error
            ? `${e.message} (BYOK chat connector optional — configure in Settings)`
            : "Chat unavailable",
      });
    } finally {
      setChatLoading(false);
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
          <select value={severity} onChange={(e) => setSeverity(e.target.value)}>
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
          Filter
          <input
            placeholder="Search resource or type…"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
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
        <button className="secondary" onClick={() => setShowAsk((s) => !s)}>
          {showAsk ? "Hide chat" : "Ask about this view"}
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
        {lastVisit && (
          <span className="muted">Last visit: {lastVisit}</span>
        )}
      </div>

      {showAsk && (
        <div className="panel">
          <strong>Ask about this view (scope: {env || "all"})</strong>
          <div className="toolbar" style={{ marginTop: "0.5rem", marginBottom: 0 }}>
            <input
              placeholder="e.g. Which production resources failed tagging controls?"
              value={question}
              onChange={(e) => setQuestion(e.target.value)}
            />
            <button disabled={chatLoading || !question.trim()} onClick={askAboutView}>
              {chatLoading ? "Asking…" : "Ask"}
            </button>
          </div>
          {chatResp && (
            <div style={{ marginTop: "0.75rem" }}>
              {chatResp.error && <div className="muted">{chatResp.error}</div>}
              {chatResp.answer && <div>{chatResp.answer}</div>}
              {chatResp.gaps && chatResp.gaps.length > 0 && (
                <div className="muted" style={{ marginTop: "0.4rem" }}>
                  Gaps ({chatResp.gaps.length}): {chatResp.gaps.slice(0, 3).join("; ")}
                </div>
              )}
            </div>
          )}
        </div>
      )}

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
                <th>Compliance</th>
              </tr>
            </thead>
            <tbody>
              {groupRows.map((r) => (
                <tr key={r.change.id}>
                  <td>
                    <div>{r.change.times.observation_time}</div>
                    <div className="muted">
                      {r.change.times.event_time || "—"}
                    </div>
                  </td>
                  <td>
                    <Link
                      to={`/resources/${encodeURIComponent(r.change.resource_id)}`}
                    >
                      {r.resource?.name || r.change.resource_id}
                    </Link>
                    <div className="muted">{r.resource?.resource_type}</div>
                  </td>
                  <td>{r.change.label}</td>
                  <td>
                    <span className={`badge ${r.classification?.environment || ""}`}>
                      {r.classification?.environment}
                    </span>
                    {r.classification?.missing_tag && (
                      <span className="badge unknown" style={{ marginLeft: 4 }}>
                        missing env tag
                      </span>
                    )}
                    <div className="muted">{r.classification?.reason}</div>
                  </td>
                  <td>
                    {r.evaluation ? (
                      <>
                        <span className={`badge ${r.evaluation.outcome}`}>
                          {r.evaluation.outcome}
                        </span>
                        <div className="muted">
                          {r.evaluation.control_id}@{r.evaluation.control_revision}
                        </div>
                      </>
                    ) : (
                      "—"
                    )}
                  </td>
                </tr>
              ))}
              {!groupRows.length && (
                <tr>
                  <td colSpan={5} className="muted">
                    No matching changes yet. Refresh Azure scope, track a
                    subscription, and run a scan.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      ))}
    </div>
  );
}
