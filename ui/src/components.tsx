import { useEffect, useState } from "react";
import { DATA_UPDATED } from "./Freshness";
import { downloadExcel, Filters, Risk, RISK_LABEL, RISKS, Sev, typeLabel } from "./estate";

export function RiskBadge({ risk }: { risk: Risk }) {
  return <span className={`risk risk-${risk}`}>{RISK_LABEL[risk]}</span>;
}

export function SevBadge({ sev }: { sev: Sev | null | undefined }) {
  if (!sev) return null;
  return <span className={`risk risk-${sev}`}>{sev}</span>;
}

/** Horizontal stacked bar of resource counts by risk (CSS only: the CSP has no inline styles). */
export function RiskBar({ byRisk, total }: { byRisk: Record<Risk, number>; total: number }) {
  if (total === 0) return <div className="riskbar riskbar-empty" />;
  return (
    <div className="riskbar" role="img" aria-label={RISKS.map((r) => `${RISK_LABEL[r]} ${byRisk[r] ?? 0}`).join(", ")}>
      {RISKS.map((r) => {
        const n = byRisk[r] ?? 0;
        if (!n) return null;
        return (
          <span
            key={r}
            className={`seg seg-${r}`}
            // Width via CSSOM (React sets element.style), which the CSP allows.
            style={{ flexGrow: n }}
            title={`${RISK_LABEL[r]}: ${n}`}
          />
        );
      })}
    </div>
  );
}

export function RiskLegend() {
  return (
    <div className="legend">
      {RISKS.map((r) => (
        <span key={r}>
          <span className={`swatch seg-${r}`} /> {RISK_LABEL[r]}
        </span>
      ))}
    </div>
  );
}

/** Explains the risk rule; keep in step with the doc comment at the top of estate.rs. */
export function RiskRule() {
  return (
    <details className="rule">
      <summary>How risk is rated</summary>
      <ul>
        <li>
          A <strong>violation</strong> is a failing policy check that needs action: not covered by an
          approved exception and past its grace period.
        </li>
        <li>
          A resource's <strong>risk</strong> is the highest severity among its security violations.
          Hygiene violations (tagging, naming) are counted but do not raise risk.
        </li>
        <li>
          <strong>None found</strong> means checks ran and found no security violation.{" "}
          <strong>Not assessed</strong> means no check covers the resource yet. That is a gap, not a
          clean result.
        </li>
        <li>
          <strong>Public exposure</strong> is flagged separately, from the network scan.
        </li>
      </ul>
    </details>
  );
}

const FILTER_LABEL: Record<string, string> = {
  subscription: "Subscription",
  type: "Type",
  environment: "Environment",
  risk: "Risk",
  tag: "Tag",
  q: "Search",
  exposed: "Public exposure",
  severity: "Severity",
  lane: "Lane",
  control: "Control",
};

export function FilterChips({
  filters,
  subName,
  onRemove,
  onClear,
}: {
  filters: Filters;
  subName: (id: string) => string;
  onRemove: (k: keyof Filters) => void;
  onClear: () => void;
}) {
  const entries = Object.entries(filters).filter(([, v]) => v) as [keyof Filters, string][];
  if (!entries.length) return null;
  const show = (k: string, v: string) => {
    if (k === "subscription") return subName(v);
    if (k === "type") return typeLabel(v);
    if (k === "risk") return v === "at_risk" ? "High or critical" : v === "violating" ? "Any violation" : RISK_LABEL[v as Risk] ?? v;
    if (k === "exposed") return "Publicly exposed";
    return v;
  };
  return (
    <div className="chips">
      {entries.map(([k, v]) => (
        <button key={k} className="chip" onClick={() => onRemove(k)} title="Remove filter">
          <span className="chip-k">{FILTER_LABEL[k]}:</span> {show(k, v)} <span aria-hidden="true">×</span>
        </button>
      ))}
      <button className="link" onClick={onClear}>
        Clear all
      </button>
    </div>
  );
}

export function ExcelButton({ filters, label = "Export to Excel" }: { filters: Filters; label?: string }) {
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  return (
    <span>
      <button
        className="excel"
        disabled={busy}
        onClick={async () => {
          setBusy(true);
          setErr("");
          try {
            await downloadExcel(filters);
          } catch (e) {
            setErr(`Export failed (${String(e)})`);
          } finally {
            setBusy(false);
          }
        }}
        title="Workbook with Summary, By subscription, Resources (one column per tag), Violations and Public exposure sheets, for the current filters"
      >
        {busy ? "Preparing…" : label}
      </button>
      {err && <span className="text-bad"> {err}</span>}
    </span>
  );
}

export function Pager({
  page,
  pageSize,
  total,
  onPage,
}: {
  page: number;
  pageSize: number;
  total: number;
  onPage: (p: number) => void;
}) {
  const pages = Math.max(1, Math.ceil(total / pageSize));
  if (total <= pageSize) return <div className="muted pager">{total.toLocaleString()} shown</div>;
  return (
    <div className="pager">
      <button className="ghost-dark" disabled={page <= 0} onClick={() => onPage(page - 1)}>
        ← Previous
      </button>
      <span className="muted">
        {(page * pageSize + 1).toLocaleString()}–{Math.min(total, (page + 1) * pageSize).toLocaleString()} of{" "}
        {total.toLocaleString()}
      </span>
      <button className="ghost-dark" disabled={page >= pages - 1} onClick={() => onPage(page + 1)}>
        Next →
      </button>
    </div>
  );
}

/** Reload data when a scan finishes (see Freshness). */
export function useDataUpdated(reload: () => void) {
  useEffect(() => {
    window.addEventListener(DATA_UPDATED, reload);
    return () => window.removeEventListener(DATA_UPDATED, reload);
  }, [reload]);
}
