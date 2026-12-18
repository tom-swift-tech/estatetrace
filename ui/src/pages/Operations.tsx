import { useEffect, useState } from "react";
import { api } from "../api";
import type {
  ChangesBeforeResponse,
  IncidentChangeMatch,
  QueuesResponse,
  SnTicket,
} from "../types";

function MatchTable({
  heading,
  matches,
}: {
  heading: string;
  matches: IncidentChangeMatch[];
}) {
  if (!matches.length) return null;
  return (
    <div style={{ marginTop: "0.75rem" }}>
      <strong>
        {heading} ({matches.length})
      </strong>
      <table style={{ marginTop: "0.35rem" }}>
        <thead>
          <tr>
            <th>Ticket</th>
            <th>Summary</th>
            <th>Match reasons</th>
            <th>Actual end / elapsed</th>
          </tr>
        </thead>
        <tbody>
          {matches.map((m) => (
            <tr key={`${m.match_kind}-${m.change.sys_id}`}>
              <td>
                <a href={m.change.link} target="_blank" rel="noreferrer">
                  {m.change.number}
                </a>
              </td>
              <td>{m.change.short_description}</td>
              <td>
                {m.reasons.map((r) => (
                  <span key={r} className="badge prod" style={{ marginRight: 4 }}>
                    {r}
                  </span>
                ))}
              </td>
              <td className="muted">
                {m.change.actual_end || m.change.actual_start || "—"}
                {m.elapsed_to_incident ? ` (${m.elapsed_to_incident} prior)` : ""}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

export default function Operations() {
  const [queues, setQueues] = useState<QueuesResponse | null>(null);
  const [incidentDetail, setIncidentDetail] = useState<ChangesBeforeResponse | null>(null);
  const [error, setError] = useState("");

  async function load() {
    try {
      const q = await api<QueuesResponse>("/connectors/servicenow/queues");
      setQueues(q);
      setError("");
    } catch (e: unknown) {
      setError(e instanceof Error ? e.message : String(e));
    }
  }

  useEffect(() => {
    load();
  }, []);

  function QueueTable({
    title,
    rows,
  }: {
    title: string;
    rows: SnTicket[] | undefined;
  }) {
    const list = rows || [];
    return (
      <div className="panel">
        <strong>
          {title} ({list.length})
        </strong>
        <table>
          <thead>
            <tr>
              <th>Number</th>
              <th>Summary</th>
              <th>State</th>
              <th>When</th>
            </tr>
          </thead>
          <tbody>
            {list.slice(0, 8).map((r) => (
              <tr key={r.sys_id}>
                <td>
                  <a href={r.link} target="_blank" rel="noreferrer">
                    {r.number}
                  </a>
                </td>
                <td>{r.short_description}</td>
                <td>
                  {r.priority ? `P${r.priority} ` : ""}
                  {r.state}
                </td>
                <td className="muted">
                  {r.actual_end || r.planned_start || r.opened_at}
                  {title.includes("incident") && (
                    <div style={{ marginTop: "0.25rem" }}>
                      <button
                        className="secondary"
                        onClick={async () => {
                          const d = await api<ChangesBeforeResponse>(
                            `/connectors/servicenow/incidents/${r.sys_id}/changes-before`,
                          );
                          setIncidentDetail(d);
                        }}
                      >
                        Changes before incident
                      </button>
                    </div>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    );
  }

  return (
    <div>
      <div className="toolbar">
        <button
          onClick={async () => {
            try {
              const q = await api<QueuesResponse>("/connectors/servicenow/queues", {
                method: "POST",
                body: "{}",
              });
              setQueues(q);
              setError("");
            } catch {
              setError(
                "ServiceNow disconnected or unavailable. Core dashboard still works.",
              );
            }
          }}
        >
          Refresh queues
        </button>
        <span className="muted">
          TZ: {queues?.timezone || "local"} · connector optional
        </span>
      </div>
      {error && <div className="panel">{error}</div>}
      {queues?.truncated && (
        <div className="badge unknown" style={{ marginBottom: "0.4rem" }}>
          Results truncated: ServiceNow paging hit its cap, so these lists may be incomplete.
        </div>
      )}
      <QueueTable title="Changes executed (48h)" rows={queues?.executed} />
      <QueueTable title="Changes scheduled today" rows={queues?.scheduled_today} />
      <QueueTable
        title="Ongoing high-priority incidents"
        rows={queues?.high_priority_incidents}
      />
      {incidentDetail && (
        <div className="panel">
          <strong>Changes before incident</strong>
          <div className="muted" style={{ marginTop: "0.25rem" }}>
            Anchor: {incidentDetail.anchor || "unavailable"} (
            {incidentDetail.anchor_source || "none"}) · Lookback:{" "}
            {incidentDetail.lookback_hours ?? 48}h · Coverage:{" "}
            {incidentDetail.coverage || "unknown"}
          </div>
          {incidentDetail.coverage && incidentDetail.coverage !== "complete" && (
            <div className="badge unknown" style={{ marginTop: "0.4rem" }}>
              Partial coverage: {incidentDetail.coverage}
            </div>
          )}
          {incidentDetail.message && (
            <div className="muted" style={{ marginTop: "0.5rem" }}>
              {incidentDetail.message}
            </div>
          )}
          <MatchTable
            heading="Implementing at incident start"
            matches={incidentDetail.implementing_at_start || []}
          />
          <MatchTable
            heading="Completed before incident"
            matches={incidentDetail.completed || []}
          />
        </div>
      )}
    </div>
  );
}
