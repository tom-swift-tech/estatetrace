import { useSearchParams } from "react-router-dom";
import { api, apiBlob } from "./api";

/** Mirrors `estate.rs`. Risk order matters: most severe first. */
export const RISKS = ["critical", "high", "medium", "low", "none", "not_assessed"] as const;
export type Risk = (typeof RISKS)[number];
export const SEVERITIES = ["critical", "high", "medium", "low"] as const;
export type Sev = (typeof SEVERITIES)[number];

export const RISK_LABEL: Record<Risk, string> = {
  critical: "Critical",
  high: "High",
  medium: "Medium",
  low: "Low",
  none: "None found",
  not_assessed: "Not assessed",
};

export type SevCounts = Record<Sev, number>;

export interface EstateRow {
  resource_id: string;
  name: string;
  resource_type: string;
  subscription_id: string;
  subscription_name: string;
  resource_group: string | null;
  location: string | null;
  environment: string;
  tags: Record<string, string>;
  last_seen: string;
  risk: Risk;
  violations: SevCounts;
  hygiene_violations: number;
  excepted: number;
  in_grace: number;
  unknown: number;
  exposure: string | null;
}

export interface Facet {
  value: string;
  count: number;
}

export interface TagFacet {
  key: string;
  count: number;
  distinct_values: number;
  values: Facet[];
}

export interface Totals {
  resources: number;
  subscriptions: number;
  subscriptions_tracked: number;
  prod_resources: number;
  by_risk: Record<Risk, number>;
  at_risk: number;
  violations: SevCounts;
  violations_total: number;
  hygiene_violations: number;
  excepted: number;
  in_grace: number;
  exposed: number;
}

export interface SubscriptionRollup {
  id: string;
  name: string;
  resources: number;
  by_risk: Record<Risk, number>;
  at_risk: number;
  violations: SevCounts;
  violations_total: number;
  exposed: number;
  last_success: string | null;
  stale: boolean;
}

export interface ControlRollup {
  control_id: string;
  lane: string;
  severity: Sev | null;
  violations: number;
  resources: number;
  prod: number;
}

export interface EstateResponse {
  as_of: string;
  last_scan_at: string | null;
  total: number;
  page: number;
  page_size: number;
  rows: EstateRow[];
  facets: {
    subscriptions: { id: string; name: string; count: number }[];
    types: Facet[];
    environments: Facet[];
    risks: Facet[];
    tags: TagFacet[];
    tag_keys_total: number;
  };
  totals: Totals;
  by_subscription: SubscriptionRollup[];
  top_types: { type: string; resources: number; at_risk: number; violations: number }[];
  top_controls: ControlRollup[];
}

export interface ViolationRow {
  resource_id: string;
  name: string;
  resource_type: string;
  subscription_id: string;
  subscription_name: string;
  resource_group: string | null;
  environment: string;
  control_id: string;
  pack_id: string;
  severity: Sev;
  lane: string;
  opened_at: string;
  age_days: number;
  detail: string;
}

export interface ViolationsResponse {
  as_of: string;
  last_scan_at: string | null;
  total: number;
  page: number;
  page_size: number;
  by_severity: SevCounts;
  by_lane: Record<string, number>;
  by_control: ControlRollup[];
  rows: ViolationRow[];
}

export interface ScanRun {
  id: string;
  started_at: string;
  finished_at: string | null;
  completeness: string;
  error: string | null;
}

export interface FreshnessResponse {
  now: string;
  scan_running: boolean;
  resource_scan: { last_success: ScanRun | null; last_attempt: ScanRun | null };
  network_scan: { last_success: ScanRun | null; last_attempt: ScanRun | null };
  scope_refreshed_at: string | null;
  subscriptions_tracked: number;
  subscriptions_stale: number;
  subscriptions: { id: string; name: string; last_success: string | null; stale: boolean }[];
}

/** Filter keys kept in the URL, so Overview tiles drill down and links can be shared. */
export const FILTER_KEYS = [
  "subscription",
  "type",
  "environment",
  "risk",
  "tag",
  "q",
  "exposed",
  "severity",
  "lane",
  "control",
] as const;
export type FilterKey = (typeof FILTER_KEYS)[number];
export type Filters = Partial<Record<FilterKey, string>>;

export function filtersFrom(params: URLSearchParams): Filters {
  const f: Filters = {};
  for (const k of FILTER_KEYS) {
    const v = params.get(k);
    if (v) f[k] = v;
  }
  return f;
}

export function toQuery(f: Filters, extra: Record<string, string | number | undefined> = {}): string {
  const p = new URLSearchParams();
  for (const k of FILTER_KEYS) {
    const v = f[k];
    if (v) p.set(k, v);
  }
  for (const [k, v] of Object.entries(extra)) {
    if (v !== undefined && v !== "") p.set(k, String(v));
  }
  const s = p.toString();
  return s ? `?${s}` : "";
}

/** URL-backed filters: setting one resets the page. */
export function useFilters(): {
  filters: Filters;
  page: number;
  sort: string;
  set: (patch: Partial<Record<FilterKey | "page" | "sort", string | undefined>>) => void;
  clear: () => void;
} {
  const [params, setParams] = useSearchParams();
  const filters = filtersFrom(params);
  const page = Number(params.get("page") || "0") || 0;
  const sort = params.get("sort") || "";
  function set(patch: Partial<Record<FilterKey | "page" | "sort", string | undefined>>) {
    // Functional form: a debounced caller holding an old `set` must not drop newer filters.
    setParams((prev) => {
      const next = new URLSearchParams(prev);
      for (const [k, v] of Object.entries(patch)) {
        if (v) next.set(k, v);
        else next.delete(k);
      }
      if (!("page" in patch)) next.delete("page");
      return next;
    });
  }
  function clear() {
    const next = new URLSearchParams();
    const keepSort = params.get("sort");
    if (keepSort) next.set("sort", keepSort);
    setParams(next);
  }
  return { filters, page, sort, set, clear };
}

export function fetchEstate(f: Filters, page = 0, pageSize = 50, sort = "") {
  return api<EstateResponse>(`/estate${toQuery(f, { page, page_size: pageSize, sort })}`);
}

export function fetchViolations(f: Filters, page = 0, pageSize = 50) {
  return api<ViolationsResponse>(`/estate/violations${toQuery(f, { page, page_size: pageSize })}`);
}

export function fetchFreshness() {
  return api<FreshnessResponse>("/freshness");
}

/** Downloads the filtered workbook with the session header (never a token in the URL). */
export async function downloadExcel(f: Filters): Promise<void> {
  const blob = await apiBlob(`/estate/export.xlsx${toQuery(f)}`);
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  const stamp = new Date().toISOString().slice(0, 16).replace(/[-:T]/g, "");
  a.download = `estatetrace-${stamp}.xlsx`;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export function resourceLink(resourceId: string): string {
  return `/resources/${encodeURIComponent(resourceId)}`;
}

/** Friendly names for common types: Azure Resource Graph returns types lower-cased. */
const TYPE_NAMES: Record<string, string> = {
  "microsoft.compute/virtualmachines": "Virtual machines",
  "microsoft.compute/virtualmachinescalesets": "VM scale sets",
  "microsoft.compute/disks": "Managed disks",
  "microsoft.storage/storageaccounts": "Storage accounts",
  "microsoft.keyvault/vaults": "Key vaults",
  "microsoft.sql/servers": "SQL servers",
  "microsoft.sql/servers/databases": "SQL databases",
  "microsoft.dbforpostgresql/flexibleservers": "PostgreSQL servers",
  "microsoft.dbformysql/flexibleservers": "MySQL servers",
  "microsoft.documentdb/databaseaccounts": "Cosmos DB accounts",
  "microsoft.web/sites": "App Service apps",
  "microsoft.web/serverfarms": "App Service plans",
  "microsoft.network/networksecuritygroups": "Network security groups",
  "microsoft.network/virtualnetworks": "Virtual networks",
  "microsoft.network/publicipaddresses": "Public IP addresses",
  "microsoft.network/networkinterfaces": "Network interfaces",
  "microsoft.network/loadbalancers": "Load balancers",
  "microsoft.network/applicationgateways": "Application gateways",
  "microsoft.containerservice/managedclusters": "AKS clusters",
  "microsoft.containerregistry/registries": "Container registries",
  "microsoft.cognitiveservices/accounts": "Azure AI services",
  "microsoft.insights/components": "Application Insights",
  "microsoft.operationalinsights/workspaces": "Log Analytics workspaces",
};

/** Short label for a resource type: a known name, else the last segment split into words. */
export function typeLabel(t: string): string {
  const known = TYPE_NAMES[t.toLowerCase()];
  if (known) return known;
  const last = t.split("/").pop() || t;
  const words = last.replace(/([a-z])([A-Z])/g, "$1 $2").toLowerCase();
  return words.charAt(0).toUpperCase() + words.slice(1);
}

export function typeProvider(t: string): string {
  const first = t.split("/")[0] || "";
  return first.replace(/^microsoft\./i, "");
}

const MIN = 60_000;
const HOUR = 60 * MIN;
const DAY = 24 * HOUR;

export function ago(iso: string | null | undefined, now = Date.now()): string {
  if (!iso) return "never";
  const t = Date.parse(iso);
  if (Number.isNaN(t)) return "unknown";
  const d = Math.max(0, now - t);
  if (d < MIN) return "just now";
  if (d < HOUR) return `${Math.round(d / MIN)} min ago`;
  if (d < DAY) return `${Math.round(d / HOUR)} h ago`;
  const days = Math.round(d / DAY);
  return days === 1 ? "1 day ago" : `${days} days ago`;
}

export function ageMs(iso: string | null | undefined, now = Date.now()): number {
  if (!iso) return Infinity;
  const t = Date.parse(iso);
  return Number.isNaN(t) ? Infinity : now - t;
}

export function when(iso: string | null | undefined): string {
  if (!iso) return "never";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleString(undefined, {
    weekday: "short",
    day: "numeric",
    month: "short",
    hour: "2-digit",
    minute: "2-digit",
  });
}

export const fmt = (n: number) => n.toLocaleString();
