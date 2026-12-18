import { useCallback, useEffect, useRef, useState } from "react";
import { Link } from "react-router-dom";
import {
  EstateResponse,
  fetchEstate,
  fetchViolations,
  fmt,
  resourceLink,
  SEVERITIES,
  typeLabel,
  useFilters,
  ViolationsResponse,
  when,
} from "../estate";
import { ExcelButton, FilterChips, Pager, RiskRule, SevBadge, useDataUpdated } from "../components";

const PAGE_SIZE = 50;

export default function Violations() {
  const { filters, page, set, clear } = useFilters();
  const [data, setData] = useState<ViolationsResponse | null>(null);
  const [facets, setFacets] = useState<EstateResponse["facets"] | null>(null);
  const [err, setErr] = useState("");
  const [search, setSearch] = useState(filters.q ?? "");
  const key = JSON.stringify([filters, page]);

  // Only the latest request may update the page: a slow older response is dropped.
  const latest = useRef(0);
  const load = useCallback(() => {
    const id = ++latest.current;
    Promise.all([
      fetchViolations(filters, page, PAGE_SIZE),
      // Facets for the dropdowns: page_size 1 keeps the payload small.
      fetchEstate({ ...filters, severity: undefined, lane: undefined, control: undefined }, 0, 1),
    ])
      .then(([v, e]) => {
        if (id !== latest.current) return;
        setData(v);
        setFacets(e.facets);
        setErr("");
      })
      .catch((e) => id === latest.current && setErr(String(e)));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [key]);
  useEffect(load, [load]);
  useDataUpdated(load);

  useEffect(() => setSearch(filters.q ?? ""), [filters.q]);
  useEffect(() => {
    const t = setTimeout(() => {
      if ((filters.q ?? "") !== search.trim()) set({ q: search.trim() || undefined });
    }, 350);
    return () => clearTimeout(t);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [search]);

  const subName = (id: string) =>
    facets?.subscriptions.find((s) => s.id.toLowerCase() === id.toLowerCase())?.name ?? id;
  const lane = filters.lane ?? "all";

  return (
    <div className="page">
      <div className="page-head">
        <div>
          <h1>Violations</h1>
          <div className="muted">
            Failing policy checks that need action, most severe and production first. Excepted and
            in-grace findings are not listed.
          </div>
        </div>
        <div className="head-actions">
          <ExcelButton filters={filters} />
        </div>
      </div>

      <div className="filterbar">
        <input
          type="search"
          aria-label="Search"
          placeholder="Search resource, group, tag…"
          value={search}
          onChange={(e) => setSearch(e.target.value)}
        />
        <select
          aria-label="Subscription"
          value={filters.subscription ?? ""}
          onChange={(e) => set({ subscription: e.target.value || undefined })}
        >
          <option value="">All subscriptions</option>
          {facets?.subscriptions.map((s) => (
            <option key={s.id} value={s.id}>
              {s.name}
            </option>
          ))}
        </select>
        <select
          aria-label="Environment"
          value={filters.environment ?? ""}
          onChange={(e) => set({ environment: e.target.value || undefined })}
        >
          <option value="">All environments</option>
          {facets?.environments.map((e) => (
            <option key={e.value} value={e.value}>
              {e.value}
            </option>
          ))}
        </select>
        <select
          aria-label="Resource type"
          value={filters.type ?? ""}
          onChange={(e) => set({ type: e.target.value || undefined })}
        >
          <option value="">All resource types</option>
          {facets?.types.map((t) => (
            <option key={t.value} value={t.value}>
              {typeLabel(t.value)} ({fmt(t.count)})
            </option>
          ))}
        </select>
        <div className="seg-toggle" role="group" aria-label="Lane">
          {[
            ["all", "All"],
            ["security", "Security"],
            ["hygiene", "Hygiene"],
          ].map(([k, label]) => (
            <button
              key={k}
              className={lane === k ? "on" : ""}
              onClick={() => set({ lane: k === "all" ? undefined : k })}
            >
              {label}
            </button>
          ))}
        </div>
      </div>
      <FilterChips filters={filters} subName={subName} onRemove={(k) => set({ [k]: undefined })} onClear={clear} />

      {err && <div className="panel text-bad">Could not load violations: {err}</div>}
      {data && (
        <>
          <div className="tiles tiles-sev">
            {SEVERITIES.map((s) => {
              const on = filters.severity === s;
              return (
                <button
                  key={s}
                  className={`tile sev-tile sev-${s}${on ? " on" : ""}`}
                  onClick={() => set({ severity: on ? undefined : s })}
                >
                  <div className="tile-label">{s}</div>
                  <div className="tile-value">{fmt(data.by_severity[s])}</div>
                </button>
              );
            })}
          </div>

          {data.by_control.length > 0 && (
            <details className="panel" open={!filters.control}>
              <summary className="panel-summary">
                <h2>By control</h2>
                <span className="muted">{fmt(data.by_control.length)} controls failing</span>
              </summary>
              <table className="compact">
                <thead>
                  <tr>
                    <th>Control</th>
                    <th>Severity</th>
                    <th className="num">Violations</th>
                    <th className="num">Resources</th>
                    <th className="num">In prod</th>
                  </tr>
                </thead>
                <tbody>
                  {data.by_control.slice(0, 15).map((c) => (
                    <tr key={c.control_id}>
                      <td>
                        <button className="link" onClick={() => set({ control: c.control_id })}>
                          {c.control_id}
                        </button>
                        {c.lane !== "security" && <span className="tag-pill">{c.lane}</span>}
                      </td>
                      <td>
                        <SevBadge sev={c.severity} />
                      </td>
                      <td className="num">{fmt(c.violations)}</td>
                      <td className="num">{fmt(c.resources)}</td>
                      <td className="num">{fmt(c.prod)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </details>
          )}

          {data.total === 0 ? (
            <div className="panel empty">No open violations match these filters.</div>
          ) : (
            <>
              <div className="table-wrap">
              <table className="data">
                <thead>
                  <tr>
                    <th>Severity</th>
                    <th>Control</th>
                    <th>Resource</th>
                    <th>Environment</th>
                    <th>Subscription</th>
                    <th className="num">Open for</th>
                    <th>Detail</th>
                  </tr>
                </thead>
                <tbody>
                  {data.rows.map((v) => (
                    <tr key={`${v.resource_id}|${v.pack_id}|${v.control_id}`}>
                      <td>
                        <SevBadge sev={v.severity} />
                      </td>
                      <td className="nowrap">
                        {v.control_id}
                        {v.lane !== "security" && <span className="tag-pill">{v.lane}</span>}
                      </td>
                      <td>
                        <Link className="strong-link" to={resourceLink(v.resource_id)}>
                          {v.name}
                        </Link>
                        <div className="muted small">
                          {typeLabel(v.resource_type)} · {v.resource_group ?? ""}
                        </div>
                      </td>
                      <td>
                        <span className={`env env-${v.environment}`}>{v.environment}</span>
                      </td>
                      <td title={v.subscription_id}>{v.subscription_name}</td>
                      <td className="num" title={`Opened ${when(v.opened_at)}`}>
                        {v.age_days === 0 ? "today" : `${fmt(v.age_days)} d`}
                      </td>
                      <td className="detail">{v.detail}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
              </div>
              <Pager page={data.page} pageSize={data.page_size} total={data.total} onPage={(p) => set({ page: String(p) })} />
            </>
          )}
        </>
      )}
      <RiskRule />
    </div>
  );
}
