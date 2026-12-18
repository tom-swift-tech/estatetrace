import { useCallback, useEffect, useRef, useState } from "react";
import { Link } from "react-router-dom";
import {
  EstateResponse,
  fetchEstate,
  fmt,
  resourceLink,
  Risk,
  RISK_LABEL,
  typeLabel,
  useFilters,
} from "../estate";
import { ExcelButton, FilterChips, Pager, RiskBadge, RiskRule, useDataUpdated } from "../components";

const PAGE_SIZE = 50;

function FacetList({
  title,
  items,
  active,
  onPick,
  limit = 8,
}: {
  title: string;
  items: { key: string; label: React.ReactNode; count: number; title?: string }[];
  active: string | undefined;
  onPick: (key: string | undefined) => void;
  limit?: number;
}) {
  const [all, setAll] = useState(false);
  const shown = all ? items : items.slice(0, limit);
  return (
    <div className="facet">
      <div className="facet-title">{title}</div>
      {shown.map((i) => {
        const on = active?.toLowerCase() === i.key.toLowerCase();
        return (
          <button
            key={i.key}
            className={`facet-item${on ? " on" : ""}${i.count === 0 ? " zero" : ""}`}
            onClick={() => onPick(on ? undefined : i.key)}
            title={i.title}
          >
            <span className="facet-label">{i.label}</span>
            <span className="facet-count">{fmt(i.count)}</span>
          </button>
        );
      })}
      {items.length > limit && (
        <button className="link small" onClick={() => setAll(!all)}>
          {all ? "Show fewer" : `Show all ${items.length}`}
        </button>
      )}
    </div>
  );
}

function ViolationCounts({ r }: { r: EstateResponse["rows"][number] }) {
  const v = r.violations;
  const parts: [string, number][] = [
    ["critical", v.critical],
    ["high", v.high],
    ["medium", v.medium],
    ["low", v.low],
  ];
  const any = parts.some(([, n]) => n > 0) || r.hygiene_violations > 0;
  if (!any) return <span className="muted">–</span>;
  return (
    <span className="vcounts">
      {parts
        .filter(([, n]) => n > 0)
        .map(([k, n]) => (
          <span key={k} className={`vc risk-${k}`} title={`${n} ${k}`}>
            {n} {k.charAt(0).toUpperCase()}
          </span>
        ))}
      {r.hygiene_violations > 0 && (
        <span className="vc vc-hygiene" title={`${r.hygiene_violations} hygiene`}>
          {r.hygiene_violations} hyg
        </span>
      )}
    </span>
  );
}

export default function Estate() {
  const { filters, page, sort, set, clear } = useFilters();
  const [data, setData] = useState<EstateResponse | null>(null);
  const [err, setErr] = useState("");
  const [loading, setLoading] = useState(false);
  const [search, setSearch] = useState(filters.q ?? "");
  const [tagInput, setTagInput] = useState("");
  const key = JSON.stringify([filters, page, sort]);

  // Only the latest request may update the page: a slow older response is dropped.
  const latest = useRef(0);
  const load = useCallback(() => {
    const id = ++latest.current;
    setLoading(true);
    fetchEstate(filters, page, PAGE_SIZE, sort)
      .then((d) => {
        if (id !== latest.current) return;
        setData(d);
        setErr("");
      })
      .catch((e) => id === latest.current && setErr(String(e)))
      .finally(() => id === latest.current && setLoading(false));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [key]);
  useEffect(load, [load]);
  useDataUpdated(load);

  // Debounced free-text search.
  useEffect(() => setSearch(filters.q ?? ""), [filters.q]);
  useEffect(() => {
    const t = setTimeout(() => {
      if ((filters.q ?? "") !== search.trim()) set({ q: search.trim() || undefined });
    }, 350);
    return () => clearTimeout(t);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [search]);

  const subName = (id: string) =>
    data?.facets.subscriptions.find((s) => s.id.toLowerCase() === id.toLowerCase())?.name ?? id;

  function addTag(expr: string) {
    const e = expr.trim();
    if (!e) return;
    const current = (filters.tag ?? "").split(";").map((s) => s.trim()).filter(Boolean);
    const key = e.split("=")[0].trim().toLowerCase();
    const next = current.filter((c) => c.split("=")[0].trim().toLowerCase() !== key).concat(e);
    set({ tag: next.join(";") });
  }

  const f = data?.facets;
  return (
    <div className="page">
      <div className="page-head">
        <div>
          <h1>Estate</h1>
          <div className="muted">
            Every tracked resource. Filter by subscription, type, environment, risk or tags.
          </div>
        </div>
        <div className="head-actions">
          <ExcelButton filters={filters} />
        </div>
      </div>

      <div className="explorer">
        <aside className="facets">
          <div className="facet">
            <label htmlFor="estate-search">Search</label>
            <input
              id="estate-search"
              type="search"
              placeholder="Name, resource group, tag…"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
            />
          </div>
          <form
            className="facet"
            onSubmit={(e) => {
              e.preventDefault();
              addTag(tagInput);
              setTagInput("");
            }}
          >
            <label htmlFor="estate-tag">Tag</label>
            <div className="input-row">
              <input
                id="estate-tag"
                list="estate-tag-keys"
                placeholder="key or key=value"
                value={tagInput}
                onChange={(e) => setTagInput(e.target.value)}
              />
              <button type="submit" className="ghost-dark" disabled={!tagInput.trim()}>
                Add
              </button>
            </div>
            <datalist id="estate-tag-keys">
              {f?.tags.flatMap((t) => [
                <option key={t.key} value={t.key} />,
                ...t.values.map((v) => <option key={`${t.key}=${v.value}`} value={`${t.key}=${v.value}`} />),
              ])}
            </datalist>
          </form>
          {f && (
            <>
              <FacetList
                title="Risk"
                active={filters.risk}
                onPick={(k) => set({ risk: k })}
                limit={6}
                items={f.risks.map((r) => ({
                  key: r.value,
                  count: r.count,
                  label: (
                    <>
                      <span className={`swatch seg-${r.value}`} /> {RISK_LABEL[r.value as Risk]}
                    </>
                  ),
                }))}
              />
              <FacetList
                title="Subscription"
                active={filters.subscription}
                onPick={(k) => set({ subscription: k })}
                items={f.subscriptions.map((s) => ({ key: s.id, label: s.name, count: s.count, title: s.id }))}
              />
              <FacetList
                title="Environment"
                active={filters.environment}
                onPick={(k) => set({ environment: k })}
                items={f.environments.map((e) => ({ key: e.value, label: e.value, count: e.count }))}
              />
              <FacetList
                title="Resource type"
                active={filters.type}
                onPick={(k) => set({ type: k })}
                items={f.types.map((t) => ({
                  key: t.value,
                  count: t.count,
                  title: t.value,
                  label: typeLabel(t.value),
                }))}
              />
              <div className="facet">
                <div className="facet-title">
                  Tags{" "}
                  {f.tag_keys_total > f.tags.length && (
                    <span className="muted">(top {f.tags.length} of {f.tag_keys_total})</span>
                  )}
                </div>
                {f.tags.length === 0 && <div className="muted">No tags on these resources.</div>}
                {f.tags.map((t) => (
                  <details key={t.key} className="tagkey">
                    <summary>
                      <span className="facet-label">{t.key}</span>
                      <span className="facet-count">{fmt(t.count)}</span>
                    </summary>
                    <button className="facet-item" onClick={() => addTag(t.key)}>
                      <span className="facet-label muted">any value</span>
                      <span className="facet-count">{fmt(t.count)}</span>
                    </button>
                    {t.values.map((v) => (
                      <button key={v.value} className="facet-item" onClick={() => addTag(`${t.key}=${v.value}`)}>
                        <span className="facet-label">{v.value || <em>(empty)</em>}</span>
                        <span className="facet-count">{fmt(v.count)}</span>
                      </button>
                    ))}
                    {t.distinct_values > t.values.length && (
                      <div className="muted small">
                        +{t.distinct_values - t.values.length} more values: type key=value above
                      </div>
                    )}
                  </details>
                ))}
              </div>
              <label className="check">
                <input
                  type="checkbox"
                  checked={!!filters.exposed}
                  onChange={(e) => set({ exposed: e.target.checked ? "1" : undefined })}
                />{" "}
                Publicly exposed only
              </label>
            </>
          )}
        </aside>

        <section className="results">
          <div className="results-head">
            <div>
              <strong>{data ? fmt(data.total) : "…"}</strong> resources
              {loading && <span className="muted"> · updating…</span>}
            </div>
            <label className="inline">
              Sort{" "}
              <select value={sort || "risk"} onChange={(e) => set({ sort: e.target.value === "risk" ? undefined : e.target.value })}>
                <option value="risk">Highest risk first</option>
                <option value="name">Name</option>
                <option value="type">Type</option>
                <option value="subscription">Subscription</option>
              </select>
            </label>
          </div>
          <FilterChips filters={filters} subName={subName} onRemove={(k) => set({ [k]: undefined })} onClear={clear} />
          {err && <div className="panel text-bad">Could not load resources: {err}</div>}
          {data && data.total === 0 && (
            <div className="panel empty">No resources match these filters.</div>
          )}
          {data && data.total > 0 && (
            <>
              <div className="table-wrap">
              <table className="data">
                <thead>
                  <tr>
                    <th>Resource</th>
                    <th>Risk</th>
                    <th>Violations</th>
                    <th>Environment</th>
                    <th>Subscription</th>
                    <th>Tags</th>
                  </tr>
                </thead>
                <tbody>
                  {data.rows.map((r) => {
                    const tags = Object.entries(r.tags);
                    return (
                      <tr key={r.resource_id}>
                        <td>
                          <Link className="strong-link" to={resourceLink(r.resource_id)}>
                            {r.name}
                          </Link>
                          <div className="muted small" title={r.resource_type}>
                            {typeLabel(r.resource_type)}
                            {r.resource_group ? ` · ${r.resource_group}` : ""}
                          </div>
                        </td>
                        <td>
                          <RiskBadge risk={r.risk} />
                          {r.exposure && (
                            <div>
                              <span className="flag-public" title={`Network verdict: ${r.exposure}`}>
                                Public
                              </span>
                            </div>
                          )}
                        </td>
                        <td>
                          <ViolationCounts r={r} />
                          {(r.excepted > 0 || r.in_grace > 0) && (
                            <div className="muted small">
                              {r.excepted > 0 && `${r.excepted} excepted`}
                              {r.excepted > 0 && r.in_grace > 0 && " · "}
                              {r.in_grace > 0 && `${r.in_grace} in grace`}
                            </div>
                          )}
                        </td>
                        <td>
                          <span className={`env env-${r.environment}`}>{r.environment}</span>
                        </td>
                        <td title={r.subscription_id}>{r.subscription_name}</td>
                        <td className="tags-cell">
                          {tags.slice(0, 3).map(([k, v]) => (
                            <button
                              key={k}
                              className="tag-pill"
                              title={`Filter by ${k}=${v}`}
                              onClick={() => addTag(`${k}=${v}`)}
                            >
                              {k}={v}
                            </button>
                          ))}
                          {tags.length > 3 && (
                            <span className="muted small" title={tags.slice(3).map(([k, v]) => `${k}=${v}`).join("\n")}>
                              +{tags.length - 3}
                            </span>
                          )}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
              </div>
              <Pager page={data.page} pageSize={data.page_size} total={data.total} onPage={(p) => set({ page: String(p) })} />
            </>
          )}
          <RiskRule />
        </section>
      </div>
    </div>
  );
}
