import { useEffect, useState } from "react";
import { useLocation } from "react-router-dom";
import { api, ensureSession } from "../api";
import type { ChangeEvent, ResourceTimelineResponse } from "../types";

function renderDiffs(c: ChangeEvent) {
  const diffs = c.property_diffs;
  if (diffs && typeof diffs === "object" && Object.keys(diffs).length > 0) {
    return (
      <table style={{ marginTop: "0.5rem" }}>
        <thead>
          <tr>
            <th>Field</th>
            <th>Before</th>
            <th>After</th>
          </tr>
        </thead>
        <tbody>
          {Object.entries(diffs).map(([field, val]) => {
            const pair =
              val && typeof val === "object" && ("before" in val || "after" in val)
                ? (val as { before?: unknown; after?: unknown })
                : { before: undefined, after: val };
            return (
              <tr key={field}>
                <td>{field}</td>
                <td className="pre">{JSON.stringify(pair.before ?? null, null, 2)}</td>
                <td className="pre">{JSON.stringify(pair.after ?? null, null, 2)}</td>
              </tr>
            );
          })}
        </tbody>
      </table>
    );
  }
  return (
    <div className="pre" style={{ marginTop: "0.5rem" }}>
      {JSON.stringify({ before: c.before, after: c.after }, null, 2)}
    </div>
  );
}

export default function ResourceDetail() {
  const loc = useLocation();
  const id = decodeURIComponent(loc.pathname.replace(/^\/resources\//, ""));
  const [data, setData] = useState<ResourceTimelineResponse | null>(null);
  const [error, setError] = useState("");

  useEffect(() => {
    api<ResourceTimelineResponse>(`/resources/${encodeURIComponent(id)}/timeline`)
      .then((d) => {
        setData(d);
        setError("");
      })
      .catch((e: unknown) =>
        setError(e instanceof Error ? e.message : String(e)),
      );
  }, [id]);

  if (error) return <div className="panel">{error}</div>;
  if (!data) return <div>Loading…</div>;

  return (
    <div>
      <h2>{data.resource?.name || id}</h2>
      <div className="muted" style={{ marginBottom: "1rem" }}>
        {id}
        {data.resource?.resource_type ? ` · ${data.resource.resource_type}` : ""}
        {data.resource?.location ? ` · ${data.resource.location}` : ""}
      </div>

      <div className="panel">
        <strong>Timeline ({data.changes.length})</strong>
        {data.changes.map((c) => (
          <div key={c.id} style={{ marginTop: "0.75rem" }}>
            <div>
              <span className="badge">{c.label}</span>{" "}
              <span className="muted">
                event {c.times?.event_time || "—"} · observed{" "}
                {c.times?.observation_time}
              </span>
            </div>
            {renderDiffs(c)}
          </div>
        ))}
        {!data.changes.length && (
          <div className="muted" style={{ marginTop: "0.5rem" }}>
            No recorded change events for this resource.
          </div>
        )}
      </div>

      <div className="panel">
        <strong>Evaluations ({data.evaluations.length})</strong>
        {data.evaluations.length > 0 ? (
          <table style={{ marginTop: "0.5rem" }}>
            <thead>
              <tr>
                <th>Control</th>
                <th>Outcome</th>
                <th>Severity</th>
                <th>Evidence / Grace</th>
              </tr>
            </thead>
            <tbody>
              {data.evaluations.map((e) => (
                <tr key={e.id}>
                  <td>
                    {e.control_id}@{e.control_revision}
                  </td>
                  <td>
                    <span className={`badge ${e.outcome}`}>{e.outcome}</span>
                  </td>
                  <td>{e.severity}</td>
                  <td className="muted">
                    {e.evidence?.field} ({e.evidence?.operator}) ={" "}
                    {JSON.stringify(e.evidence?.observed ?? null)}
                    {e.evidence?.grace_period_hours && e.outcome === "fail" && (
                      <span className="badge unknown" style={{ marginLeft: 6 }}>
                        grace {e.evidence.grace_period_hours}h
                      </span>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        ) : (
          <div className="muted" style={{ marginTop: "0.5rem" }}>
            No evaluations recorded.
          </div>
        )}
      </div>

      <div className="panel">
        <strong>Related ServiceNow tickets ({data.tickets.length})</strong>
        {data.tickets.length > 0 ? (
          <table style={{ marginTop: "0.5rem" }}>
            <thead>
              <tr>
                <th>Number</th>
                <th>Relationship</th>
                <th>Status</th>
                <th>Service</th>
              </tr>
            </thead>
            <tbody>
              {data.tickets.map((t) => (
                <tr key={t.id}>
                  <td>{t.record_number || t.record_id}</td>
                  <td>{t.relationship_type}</td>
                  <td>{t.lookup_status}</td>
                  <td className="muted">{t.owning_service || "—"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        ) : (
          <div className="muted" style={{ marginTop: "0.5rem" }}>
            No linked tickets.
          </div>
        )}
      </div>

      <button
        onClick={async () => {
          const token = await ensureSession();
          const res = await fetch("/api/evidence/export", {
            method: "POST",
            headers: {
              "content-type": "application/json",
              "x-session-token": token,
            },
            body: JSON.stringify({ resource_id: id }),
          });
          const blob = await res.blob();
          const url = URL.createObjectURL(blob);
          const a = document.createElement("a");
          a.href = url;
          a.download = "evidence.json";
          a.click();
          URL.revokeObjectURL(url);
        }}
      >
        Export evidence
      </button>
    </div>
  );
}
