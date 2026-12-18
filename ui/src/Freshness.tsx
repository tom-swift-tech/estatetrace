import { useCallback, useEffect, useRef, useState } from "react";
import { api, isScanRunning, SCAN_RUNNING_MESSAGE } from "./api";
import { ago, ageMs, fetchFreshness, FreshnessResponse, when } from "./estate";

/** Fired on window when a scan finishes, so open pages reload their data. */
export const DATA_UPDATED = "estatetrace:data-updated";

const DAY = 24 * 60 * 60 * 1000;

type Tone = "ok" | "warn" | "bad" | "busy";

function status(f: FreshnessResponse): { tone: Tone; text: string } {
  const success = f.resource_scan.last_success;
  const attempt = f.resource_scan.last_attempt;
  if (f.scan_running) return { tone: "busy", text: "Scanning Azure now" };
  if (!success) return { tone: "bad", text: "No Azure data yet" };
  if (attempt && attempt.id !== success.id && attempt.completeness === "failed") {
    return { tone: "warn", text: `Last scan failed ${ago(attempt.started_at)}` };
  }
  const age = ageMs(success.finished_at ?? success.started_at);
  if (age > DAY) return { tone: "warn", text: `Data is ${ago(success.finished_at)}` };
  if (f.subscriptions_stale > 0) {
    return {
      tone: "warn",
      text: `${f.subscriptions_stale} of ${f.subscriptions_tracked} subscriptions behind`,
    };
  }
  if (success.completeness === "partial") return { tone: "warn", text: "Last scan was partial" };
  return { tone: "ok", text: "Up to date" };
}

/**
 * Header strip on every page: when Azure data was last read, whether anything is behind,
 * and a refresh button. Polls once a minute, every 5 s while a scan runs.
 */
export default function Freshness() {
  const [f, setF] = useState<FreshnessResponse | null>(null);
  const [err, setErr] = useState("");
  const [msg, setMsg] = useState("");
  const [starting, setStarting] = useState(false);
  const wasRunning = useRef(false);
  const lastSuccessId = useRef<string | null>(null);

  const load = useCallback(async () => {
    try {
      const next = await fetchFreshness();
      const successId = next.resource_scan.last_success?.id ?? null;
      // A scan we watched finish, or one (scheduler, another tab) that ran between polls.
      const newData = lastSuccessId.current !== null && successId !== lastSuccessId.current;
      if ((wasRunning.current && !next.scan_running) || newData) {
        window.dispatchEvent(new Event(DATA_UPDATED));
        setMsg("Scan finished: pages now show the new data.");
      }
      lastSuccessId.current = successId;
      wasRunning.current = next.scan_running;
      setF(next);
      setErr("");
    } catch (e) {
      setErr(`Could not read data freshness (${String(e)})`);
    }
  }, []);

  useEffect(() => {
    load();
    const t = setInterval(load, f?.scan_running || starting ? 5000 : 60000);
    return () => clearInterval(t);
  }, [load, f?.scan_running, starting]);

  async function refresh() {
    setStarting(true);
    setMsg("");
    try {
      await api("/scan", { method: "POST", body: JSON.stringify({ subscription_ids: null }) });
      wasRunning.current = true;
      setMsg("Azure scan started. This page updates when it finishes.");
      await load();
    } catch (e) {
      setMsg(isScanRunning(e) ? SCAN_RUNNING_MESSAGE : `Could not start a scan (${String(e)}).`);
    } finally {
      setStarting(false);
    }
  }

  if (err) return <div className="fresh fresh-bad">{err}</div>;
  if (!f) return <div className="fresh muted-light">Checking Azure data…</div>;

  const s = status(f);
  const success = f.resource_scan.last_success;
  const asOf = success?.finished_at ?? success?.started_at ?? null;
  return (
    <div className="fresh-wrap">
      <details className="fresh-details">
        <summary className={`fresh fresh-${s.tone}`}>
          <span className="fresh-dot" aria-hidden="true" />
          <span>
            <span className="fresh-label">Azure data as of </span>
            <strong>{asOf ? when(asOf) : "never"}</strong>
            {asOf && <span className="fresh-ago"> · {ago(asOf)}</span>}
          </span>
          <span className="fresh-status">{s.text}</span>
        </summary>
        <div className="fresh-pop">
          <table className="compact">
            <tbody>
              <tr>
                <th>Resources and policy</th>
                <td>
                  {success ? `${when(asOf)} (${success.completeness})` : "never scanned"}
                  {f.resource_scan.last_attempt?.completeness === "failed" &&
                    f.resource_scan.last_attempt.id !== success?.id && (
                      <div className="text-bad">
                        Failed attempt {when(f.resource_scan.last_attempt.started_at)}
                        {f.resource_scan.last_attempt.error
                          ? `: ${f.resource_scan.last_attempt.error}`
                          : ""}
                      </div>
                    )}
                </td>
              </tr>
              <tr>
                <th>Network exposure</th>
                <td>
                  {f.network_scan.last_success
                    ? when(f.network_scan.last_success.finished_at ?? f.network_scan.last_success.started_at)
                    : "never scanned"}
                </td>
              </tr>
              <tr>
                <th>Subscription list</th>
                <td>{when(f.scope_refreshed_at)}</td>
              </tr>
            </tbody>
          </table>
          {f.subscriptions.length > 0 && (
            <>
              <div className="pop-title">Per subscription</div>
              <div className="pop-scroll">
                <table className="compact">
                  <tbody>
                    {f.subscriptions.map((s) => (
                      <tr key={s.id}>
                        <td title={s.id}>{s.name}</td>
                        <td className={s.stale ? "text-warn" : ""}>
                          {s.last_success ? ago(s.last_success) : "never read"}
                          {s.stale ? " · behind" : ""}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </>
          )}
        </div>
      </details>
      <button
        className="ghost"
        onClick={refresh}
        disabled={starting || f.scan_running}
        title="Read the latest resources and policy results from Azure"
      >
        {f.scan_running ? "Scanning…" : "Refresh from Azure"}
      </button>
      {msg && <span className="fresh-msg">{msg}</span>}
    </div>
  );
}
