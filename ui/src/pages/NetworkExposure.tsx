import { useCallback, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { api, isScanRunning, SCAN_RUNNING_MESSAGE } from "../api";

const EXPOSURE_PAGE_SIZE = 100;
const EXPOSURE_EXPORT_PAGE_SIZE = 200;

interface AclEntry {
  raw: string;
  source_field: string;
  rule_name?: string;
  matched_label?: string;
}

interface NetworkFinding {
  resource_id: string;
  subscription_id: string;
  subscription_name?: string;
  tenant_id: string;
  resource_type: string;
  name: string;
  resource_group?: string;
  location?: string;
  verdict: string;
  outcome: string;
  public_network_access?: string;
  default_action?: string;
  bypass?: string;
  offending_entries: AclEntry[];
  known_network_matches: AclEntry[];
  microsoft_excluded: AclEntry[];
  private_matches: AclEntry[];
  notes: string[];
  evaluated_at: string;
}

interface KnownNetwork {
  id: string;
  name: string;
  cidrs: string[];
  kind: string;
  owner?: string;
  notes?: string;
  enabled: boolean;
}

interface NetworkExposureResponse {
  findings: NetworkFinding[];
  summary: {
    total: number;
    fail: number;
    pass: number;
    unknown: number;
    unrestricted_public: number;
    public_ip_allowed: number;
    allow_azure_services: number;
    internal_only: number;
    microsoft_only: number;
    public_disabled: number;
    unreadable: number;
  };
  pagination: {
    page: number;
    page_size: number;
    total: number;
  };
  known_networks: KnownNetwork[];
  service_tags: {
    refreshed_at?: string | null;
    tag_count: number;
    prefix_count: number;
  };
}

export default function NetworkExposure() {
  const [data, setData] = useState<NetworkExposureResponse | null>(null);
  const [outcome, setOutcome] = useState("fail");
  const [searchInput, setSearchInput] = useState("");
  const [search, setSearch] = useState("");
  const [page, setPage] = useState(0);
  const [trackedOnly, setTrackedOnly] = useState(false);
  const [includeDevAndPayg, setIncludeDevAndPayg] = useState(false);
  const [msg, setMsg] = useState("");
  const [busy, setBusy] = useState(false);
  const [loading, setLoading] = useState(false);

  // Known Network form
  const [knName, setKnName] = useState("");
  const [knCidrs, setKnCidrs] = useState("");
  const [knOwner, setKnOwner] = useState("");
  const [knNotes, setKnNotes] = useState("");

  const load = useCallback(async (signal?: AbortSignal) => {
    const params = new URLSearchParams({
      page: String(page),
      page_size: String(EXPOSURE_PAGE_SIZE),
    });
    if (outcome) params.set("outcome", outcome);
    if (search) params.set("search", search);

    try {
      setLoading(true);
      const res = await api<NetworkExposureResponse>(`/network/exposure?${params}`, { signal });
      const lastPage = Math.max(0, Math.ceil(res.pagination.total / res.pagination.page_size) - 1);
      if (page > lastPage) {
        setPage(lastPage);
        return;
      }
      setData(res);
    } catch (e: unknown) {
      if (!signal?.aborted) {
        setMsg(e instanceof Error ? e.message : String(e));
      }
    } finally {
      if (!signal?.aborted) setLoading(false);
    }
  }, [outcome, page, search]);

  useEffect(() => {
    const controller = new AbortController();
    void load(controller.signal);
    return () => controller.abort();
  }, [load]);

  useEffect(() => {
    const timer = window.setTimeout(() => {
      setSearch(searchInput.trim());
      setPage(0);
    }, 300);
    return () => window.clearTimeout(timer);
  }, [searchInput]);

  async function saveKnownNetwork(e?: React.FormEvent) {
    if (e) e.preventDefault();
    const cidrs = knCidrs
      .split(/[\n,]+/)
      .map((s) => s.trim())
      .filter(Boolean);
    if (!knName.trim() || !cidrs.length) {
      setMsg("Provide a Known Network name and at least one valid IP, CIDR, or start-end range.");
      return;
    }
    try {
      setBusy(true);
      const r = await api<{ reevaluated: number }>("/network/known-networks", {
        method: "POST",
        body: JSON.stringify({
          name: knName.trim(),
          cidrs,
          kind: "internal",
          owner: knOwner.trim() || null,
          notes: knNotes.trim() || null,
          enabled: true,
        }),
      });
      setKnName("");
      setKnCidrs("");
      setKnOwner("");
      setKnNotes("");
      setMsg(`Saved Known Network and re-evaluated ${r.reevaluated} resources.`);
      await load();
    } catch (err: any) {
      setMsg(`Failed to save Known Network (check CIDR syntax): ${err.message}`);
    } finally {
      setBusy(false);
    }
  }

  async function toggleKnownNetwork(kn: KnownNetwork) {
    try {
      setBusy(true);
      await api("/network/known-networks", {
        method: "POST",
        body: JSON.stringify({ ...kn, enabled: !kn.enabled }),
      });
      await load();
    } finally {
      setBusy(false);
    }
  }

  async function deleteKnownNetwork(id: string) {
    try {
      setBusy(true);
      await api(`/network/known-networks/${encodeURIComponent(id)}`, {
        method: "DELETE",
      });
      await load();
    } finally {
      setBusy(false);
    }
  }

  function prefillApproveIp(raw: string) {
    setKnCidrs((prev) => (prev ? `${prev}, ${raw}` : raw));
    if (!knName) {
      setKnName(`Approved ${raw}`);
    }
    setMsg(`Pre-filled ${raw} in Known Networks form below — add a name/justification and Save.`);
  }

  async function exportJson() {
    setBusy(true);
    setMsg("Preparing JSON export…");
    try {
      const exported: NetworkFinding[] = [];
      let total = 0;
      let exportPage = 0;
      let response: NetworkExposureResponse | null = null;
      do {
        const params = new URLSearchParams({
          page: String(exportPage),
          page_size: String(EXPOSURE_EXPORT_PAGE_SIZE),
        });
        if (outcome) params.set("outcome", outcome);
        if (search) params.set("search", search);
        response = await api<NetworkExposureResponse>(`/network/exposure?${params}`);
        total = response.pagination.total;
        exported.push(...response.findings);
        exportPage += 1;
      } while (exported.length < total && response.findings.length > 0);

      const blob = new Blob(
        [
          JSON.stringify(
            {
              summary: response?.summary ?? data?.summary ?? {},
              findings: exported,
              known_networks: response?.known_networks ?? knownNetworks,
            },
            null,
            2,
          ),
        ],
        { type: "application/json" },
      );
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = "network-exposure.json";
      a.click();
      URL.revokeObjectURL(url);
      setMsg(`Exported ${exported.length} matching findings.`);
    } catch (e: unknown) {
      setMsg(`Export failed: ${e instanceof Error ? e.message : String(e)}`);
    } finally {
      setBusy(false);
    }
  }

  const findings = data?.findings ?? [];
  const summary = data?.summary;
  const st = data?.service_tags;
  const knownNetworks = data?.known_networks ?? [];
  const pageInfo = data?.pagination;
  const total = pageInfo?.total ?? 0;
  const pageSize = pageInfo?.page_size ?? EXPOSURE_PAGE_SIZE;
  const lastPage = Math.max(0, Math.ceil(total / pageSize) - 1);
  const firstItem = total === 0 ? 0 : page * pageSize + 1;
  const lastItem = Math.min((page + 1) * pageSize, total);

  return (
    <div>
      <div className="toolbar">
        <button
          disabled={busy}
          onClick={async () => {
            setBusy(true);
            setMsg("Starting tenant-wide network ACL scan…");
            try {
              await api("/network/scan", {
                method: "POST",
                body: JSON.stringify({
                  tracked_only: trackedOnly,
                  include_dev_and_payg: includeDevAndPayg,
                }),
              });
              setMsg("Network exposure scan started in background. Click Refresh in a few seconds.");
              setTimeout(load, 2500);
            } catch (e: any) {
              setMsg(isScanRunning(e) ? SCAN_RUNNING_MESSAGE : e.message);
            } finally {
              setBusy(false);
            }
          }}
        >
          Scan tenant network ACLs
        </button>
        <label style={{ display: "inline-flex", alignItems: "center", gap: "0.35rem" }}>
          <input
            type="checkbox"
            checked={includeDevAndPayg}
            onChange={(e) => setIncludeDevAndPayg(e.target.checked)}
          />
          Include Visual Studio / Dev / Pay-As-You-Go
        </label>
        <label style={{ display: "inline-flex", alignItems: "center", gap: "0.35rem" }}>
          <input
            type="checkbox"
            checked={trackedOnly}
            onChange={(e) => setTrackedOnly(e.target.checked)}
          />
          Tracked subscriptions only
        </label>
        <button
          className="secondary"
          disabled={busy}
          onClick={async () => {
            setBusy(true);
            setMsg("Refreshing Microsoft Azure Service Tags via Azure CLI…");
            try {
              const r = await api<{ tag_count: number; prefix_count: number; reevaluated: number }>(
                "/network/service-tags/refresh",
                { method: "POST", body: JSON.stringify({ location: "eastus" }) },
              );
              setMsg(
                `Loaded ${r.prefix_count} Microsoft IP prefixes (${r.tag_count} tags) and re-evaluated ${r.reevaluated} resources.`,
              );
              await load();
            } catch (e: any) {
              setMsg(`Service Tags refresh failed: ${e.message}`);
            } finally {
              setBusy(false);
            }
          }}
        >
          Refresh Microsoft IPs
        </button>
        <button
          className="secondary"
          disabled={busy}
          onClick={async () => {
            setBusy(true);
            try {
              const r = await api<{ reevaluated: number }>("/network/reevaluate", {
                method: "POST",
                body: "{}",
              });
              setMsg(`Re-evaluated ${r.reevaluated} resources against Known Networks & Microsoft IPs.`);
              await load();
            } finally {
              setBusy(false);
            }
          }}
        >
          Re-evaluate
        </button>
        <button className="secondary" onClick={() => void load()}>
          Refresh
        </button>
        <button className="secondary" disabled={busy || loading} onClick={() => void exportJson()}>
          Export JSON
        </button>
      </div>

      <div className="muted" style={{ marginBottom: "0.75rem" }}>
        Microsoft Service Tags cache:{" "}
        {st?.prefix_count
          ? `${st.prefix_count} prefixes (${st.tag_count} tags), refreshed ${st.refreshed_at}`
          : "not loaded yet — click Refresh Microsoft IPs to exclude Microsoft IP ranges"}
      </div>

      {msg && <div className="panel">{msg}</div>}

      <div className="panel" style={{ display: "flex", gap: "1.25rem", flexWrap: "wrap" }}>
        <div>
          <strong>Total:</strong> {summary?.total ?? 0}
        </div>
        <div>
          <span className="badge fail">Fail: {summary?.fail ?? 0}</span>{" "}
          <span className="muted">
            (unrestricted: {summary?.unrestricted_public ?? 0}, public IP: {summary?.public_ip_allowed ?? 0},
            allow-Azure-services: {summary?.allow_azure_services ?? 0})
          </span>
        </div>
        <div>
          <span className="badge pass">Pass: {summary?.pass ?? 0}</span>{" "}
          <span className="muted">
            (disabled: {summary?.public_disabled ?? 0}, internal/known: {summary?.internal_only ?? 0},
            Microsoft-only: {summary?.microsoft_only ?? 0})
          </span>
        </div>
        <div>
          <span className="badge unknown">Unreadable: {summary?.unknown ?? 0}</span>
        </div>
      </div>

      <div className="panel">
        <strong>Known Networks ({knownNetworks.length})</strong>
        <div className="muted" style={{ marginBottom: "0.5rem" }}>
          Approved internal/corporate egress CIDRs, IPs, or ranges. Configured once here and automatically applied across every resource in the tenant.
        </div>
        <form onSubmit={saveKnownNetwork} style={{ display: "grid", gap: "0.4rem", maxWidth: "46rem" }}>
          <div style={{ display: "flex", gap: "0.5rem", flexWrap: "wrap" }}>
            <input
              placeholder="Name (e.g. Corp HQ Egress)"
              value={knName}
              onChange={(e) => setKnName(e.target.value)}
            />
            <input
              placeholder="CIDRs / IPs / ranges (comma-separated)"
              value={knCidrs}
              onChange={(e) => setKnCidrs(e.target.value)}
              style={{ flex: 1, minWidth: "16rem" }}
            />
          </div>
          <div style={{ display: "flex", gap: "0.5rem", flexWrap: "wrap" }}>
            <input
              placeholder="Owner (e.g. NetSec)"
              value={knOwner}
              onChange={(e) => setKnOwner(e.target.value)}
            />
            <input
              placeholder="Justification / ticket reference"
              value={knNotes}
              onChange={(e) => setKnNotes(e.target.value)}
              style={{ flex: 1, minWidth: "16rem" }}
            />
            <button type="submit" disabled={busy}>
              Save Known Network
            </button>
          </div>
        </form>

        {knownNetworks.length > 0 && (
          <table style={{ marginTop: "0.75rem" }}>
            <thead>
              <tr>
                <th>Name</th>
                <th>CIDRs / IPs</th>
                <th>Owner & Notes</th>
                <th>Status</th>
                <th>Actions</th>
              </tr>
            </thead>
            <tbody>
              {knownNetworks.map((kn) => (
                <tr key={kn.id}>
                  <td>{kn.name}</td>
                  <td>
                    <code>{kn.cidrs.join(", ")}</code>
                  </td>
                  <td className="muted">
                    {kn.owner || "—"} {kn.notes ? `· ${kn.notes}` : ""}
                  </td>
                  <td>{kn.enabled ? "enabled" : "disabled"}</td>
                  <td>
                    <button
                      className="secondary"
                      disabled={busy}
                      onClick={() => toggleKnownNetwork(kn)}
                    >
                      {kn.enabled ? "Disable" : "Enable"}
                    </button>{" "}
                    <button
                      className="secondary"
                      disabled={busy}
                      onClick={() => deleteKnownNetwork(kn.id)}
                    >
                      Delete
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>

      <div className="toolbar">
        <label>
          Outcome
          <select
            value={outcome}
            onChange={(e) => {
              setOutcome(e.target.value);
              setPage(0);
            }}
          >
            <option value="fail">Failing / Exposed</option>
            <option value="unknown">Unreadable</option>
            <option value="pass">Passing</option>
            <option value="">All</option>
          </select>
        </label>
        <input
          placeholder="Filter by resource, type, subscription, or IP"
          value={searchInput}
          onChange={(e) => setSearchInput(e.target.value)}
          style={{ minWidth: "18rem" }}
        />
      </div>

      <table>
        <thead>
          <tr>
            <th>Resource</th>
            <th>Verdict</th>
            <th>Public Access / Default</th>
            <th>Offending Public IPs</th>
            <th>Approved (Internal / Known / Microsoft)</th>
          </tr>
        </thead>
        <tbody>
          {loading ? (
            <tr>
              <td colSpan={5} className="muted">
                Loading findings…
              </td>
            </tr>
          ) : findings.map((f) => (
            <tr key={f.resource_id}>
              <td>
                <Link to={`/resources/${encodeURIComponent(f.resource_id)}`}>{f.name}</Link>
                <div className="muted">{f.resource_type}</div>
                <div className="muted">{f.subscription_name || "Unknown subscription"}</div>
              </td>
              <td>
                <span className={`badge ${f.outcome}`}>{f.verdict}</span>
                {f.notes?.map((n, i) => (
                  <div key={i} className="muted">
                    {n}
                  </div>
                ))}
              </td>
              <td>
                <div>PNA: {f.public_network_access || "—"}</div>
                <div className="muted">Default: {f.default_action || "—"}</div>
              </td>
              <td>
                {f.offending_entries.length === 0 ? (
                  "—"
                ) : (
                  f.offending_entries.map((e, i) => (
                    <div key={i} style={{ marginBottom: "0.25rem" }}>
                      <code>{e.raw}</code>{" "}
                      {e.rule_name && <span className="muted">({e.rule_name})</span>}{" "}
                      {!e.raw.includes("0.0.0.0") && !e.raw.includes("*") && (
                        <button
                          className="secondary"
                          style={{ padding: "0.1rem 0.4rem", fontSize: "0.75rem" }}
                          onClick={() => prefillApproveIp(e.raw)}
                        >
                          + Known Network
                        </button>
                      )}
                    </div>
                  ))
                )}
              </td>
              <td>
                {f.known_network_matches.map((e, i) => (
                  <div key={`kn-${i}`}>
                    <code>{e.raw}</code>{" "}
                    <span className="badge pass">{e.matched_label || "Known"}</span>
                  </div>
                ))}
                {f.microsoft_excluded.map((e, i) => (
                  <div key={`ms-${i}`}>
                    <code>{e.raw}</code>{" "}
                    <span className="badge">{e.matched_label || "Microsoft"}</span>
                  </div>
                ))}
                {f.private_matches.map((e, i) => (
                  <div key={`pr-${i}`} className="muted">
                    <code>{e.raw}</code> (Private)
                  </div>
                ))}
                {f.known_network_matches.length === 0 &&
                  f.microsoft_excluded.length === 0 &&
                  f.private_matches.length === 0 &&
                  "—"}
              </td>
            </tr>
          ))}
          {!loading && !findings.length && (
            <tr>
              <td colSpan={5} className="muted">
                No matching network exposure findings.
              </td>
            </tr>
          )}
        </tbody>
      </table>
      <div className="toolbar" aria-label="Network exposure result pages">
        <span className="muted">
          Showing {firstItem}–{lastItem} of {total} matching findings
        </span>
        <button
          className="secondary"
          disabled={loading || busy || page === 0}
          onClick={() => setPage((current) => Math.max(0, current - 1))}
        >
          Previous
        </button>
        <span className="muted">
          Page {page + 1} of {Math.max(1, lastPage + 1)}
        </span>
        <button
          className="secondary"
          disabled={loading || busy || page >= lastPage}
          onClick={() => setPage((current) => Math.min(lastPage, current + 1))}
        >
          Next
        </button>
      </div>
    </div>
  );
}
