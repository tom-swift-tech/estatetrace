import { useCallback, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import {
  ago,
  EstateResponse,
  fetchEstate,
  fmt,
  toQuery,
  typeLabel,
  typeProvider,
  useFilters,
} from "../estate";
import {
  ExcelButton,
  RiskBar,
  RiskLegend,
  RiskRule,
  SevBadge,
  useDataUpdated,
} from "../components";

function Tile({
  to,
  label,
  value,
  sub,
  tone = "",
}: {
  to: string;
  label: string;
  value: number;
  sub?: React.ReactNode;
  tone?: string;
}) {
  return (
    <Link to={to} className={`tile ${tone}`}>
      <div className="tile-label">{label}</div>
      <div className="tile-value">{fmt(value)}</div>
      {sub && <div className="tile-sub">{sub}</div>}
    </Link>
  );
}

export default function Overview() {
  const { filters, set } = useFilters();
  // The overview is scoped by subscription and environment only.
  const scope = { subscription: filters.subscription, environment: filters.environment };
  const [data, setData] = useState<EstateResponse | null>(null);
  const [err, setErr] = useState("");

  const load = useCallback(() => {
    fetchEstate(scope, 0, 1)
      .then((d) => {
        setData(d);
        setErr("");
      })
      .catch((e) => setErr(String(e)));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [scope.subscription, scope.environment]);
  useEffect(load, [load]);
  useDataUpdated(load);

  if (err) return <div className="panel text-bad">Could not load the estate: {err}</div>;
  if (!data) return <div className="muted">Loading the estate…</div>;

  const t = data.totals;
  const q = (extra: Record<string, string>) => toQuery({ ...scope, ...extra });
  const empty = t.resources === 0;

  return (
    <div className="page">
      <div className="page-head">
        <div>
          <h1>Estate overview</h1>
          <div className="muted">
            {fmt(t.subscriptions)} of {fmt(t.subscriptions_tracked)} tracked subscriptions ·{" "}
            {fmt(t.resources)} resources · {fmt(t.prod_resources)} in production
          </div>
        </div>
        <div className="head-actions">
          <select
            aria-label="Subscription"
            value={filters.subscription ?? ""}
            onChange={(e) => set({ subscription: e.target.value || undefined })}
          >
            <option value="">All subscriptions</option>
            {data.facets.subscriptions.map((s) => (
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
            {data.facets.environments.map((e) => (
              <option key={e.value} value={e.value}>
                {e.value} ({fmt(e.count)})
              </option>
            ))}
          </select>
          <ExcelButton filters={scope} />
        </div>
      </div>

      {empty ? (
        <div className="panel empty">
          <h2>No resources yet</h2>
          <p>
            Choose which subscriptions to track under <Link to="/scope">Azure scope</Link>, then use{" "}
            <strong>Refresh from Azure</strong> at the top of the page.
          </p>
        </div>
      ) : (
        <>
          <div className="tiles">
            <Tile
              to={`/estate${q({ risk: "at_risk" })}`}
              label="Resources at high or critical risk"
              value={t.at_risk}
              tone={t.at_risk ? "tone-bad" : "tone-ok"}
              sub={`${fmt(t.by_risk.critical)} critical · ${fmt(t.by_risk.high)} high`}
            />
            <Tile
              to={`/violations${q({})}`}
              label="Open security violations"
              value={t.violations_total}
              tone={t.violations.critical + t.violations.high ? "tone-bad" : ""}
              sub={
                <>
                  {fmt(t.violations.critical)} critical · {fmt(t.violations.high)} high ·{" "}
                  {fmt(t.violations.medium + t.violations.low)} other
                </>
              }
            />
            <Tile
              to={`/estate${q({ exposed: "1" })}`}
              label="Publicly exposed"
              value={t.exposed}
              tone={t.exposed ? "tone-warn" : "tone-ok"}
              sub="Reachable from the internet"
            />
            <Tile
              to={`/estate${q({ risk: "not_assessed" })}`}
              label="Not assessed"
              value={t.by_risk.not_assessed}
              tone={t.by_risk.not_assessed ? "tone-muted" : ""}
              sub="No policy check covers these yet"
            />
            <Tile
              to={`/violations${q({ lane: "hygiene" })}`}
              label="Hygiene violations"
              value={t.hygiene_violations}
              sub={`${fmt(t.excepted)} excepted · ${fmt(t.in_grace)} in grace period`}
            />
          </div>

          <section className="panel">
            <div className="panel-head">
              <h2>Risk by subscription</h2>
              <RiskLegend />
            </div>
            <table className="rollup">
              <thead>
                <tr>
                  <th>Subscription</th>
                  <th className="bar-col">Resources by risk</th>
                  <th className="num">Resources</th>
                  <th className="num">High / critical</th>
                  <th className="num">Violations</th>
                  <th className="num">Exposed</th>
                  <th>Azure data</th>
                </tr>
              </thead>
              <tbody>
                {data.by_subscription.map((s) => (
                  <tr key={s.id}>
                    <td>
                      <Link className="strong-link" to={`/estate${toQuery({ ...scope, subscription: s.id })}`}>
                        {s.name}
                      </Link>
                    </td>
                    <td className="bar-col">
                      <RiskBar byRisk={s.by_risk} total={s.resources} />
                    </td>
                    <td className="num">{fmt(s.resources)}</td>
                    <td className="num">
                      {s.at_risk ? (
                        <Link
                          className="text-bad strong-link"
                          to={`/estate${toQuery({ ...scope, subscription: s.id, risk: "at_risk" })}`}
                        >
                          {fmt(s.at_risk)}
                        </Link>
                      ) : (
                        <span className="muted">0</span>
                      )}
                    </td>
                    <td className="num">
                      <Link to={`/violations${toQuery({ ...scope, subscription: s.id })}`}>
                        {fmt(s.violations_total)}
                      </Link>
                    </td>
                    <td className="num">{s.exposed ? fmt(s.exposed) : <span className="muted">0</span>}</td>
                    <td className={s.stale ? "text-warn" : "muted"}>
                      {s.last_success ? ago(s.last_success) : "never read"}
                      {s.stale ? " · behind" : ""}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </section>

          <div className="cols-2">
            <section className="panel">
              <div className="panel-head">
                <h2>Most serious failing controls</h2>
                <Link to={`/violations${q({})}`}>All violations →</Link>
              </div>
              {data.top_controls.length === 0 ? (
                <p className="muted">No open violations.</p>
              ) : (
                <table className="compact">
                  <thead>
                    <tr>
                      <th>Control</th>
                      <th>Severity</th>
                      <th className="num">Resources</th>
                      <th className="num">In prod</th>
                    </tr>
                  </thead>
                  <tbody>
                    {data.top_controls.map((c) => (
                      <tr key={c.control_id}>
                        <td>
                          <Link to={`/violations${q({ control: c.control_id, lane: "all" })}`}>{c.control_id}</Link>
                          {c.lane !== "security" && <span className="tag-pill">{c.lane}</span>}
                        </td>
                        <td>
                          <SevBadge sev={c.severity} />
                        </td>
                        <td className="num">{fmt(c.resources)}</td>
                        <td className="num">{fmt(c.prod)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}
            </section>
            <section className="panel">
              <div className="panel-head">
                <h2>Resource types with most violations</h2>
                <Link to={`/estate${q({})}`}>Browse estate →</Link>
              </div>
              <table className="compact">
                <thead>
                  <tr>
                    <th>Type</th>
                    <th className="num">Resources</th>
                    <th className="num">High / critical</th>
                    <th className="num">Violations</th>
                  </tr>
                </thead>
                <tbody>
                  {data.top_types.map((ty) => (
                    <tr key={ty.type}>
                      <td>
                        <Link to={`/estate${q({ type: ty.type })}`} title={ty.type}>
                          {typeLabel(ty.type)}
                        </Link>{" "}
                        <span className="muted">{typeProvider(ty.type)}</span>
                      </td>
                      <td className="num">{fmt(ty.resources)}</td>
                      <td className="num">{ty.at_risk ? <span className="text-bad">{fmt(ty.at_risk)}</span> : 0}</td>
                      <td className="num">{fmt(ty.violations)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </section>
          </div>
          <RiskRule />
        </>
      )}
    </div>
  );
}
