import { useEffect, useState } from "react";
import { api } from "./api";

interface SubscriptionRow {
  id: string;
  name: string;
}

/**
 * Display label for a subscription: its discovered name, or the id when the name is not known
 * (not discovered yet, or the lookup failed), so a row is never left unidentified.
 * Each page that uses it fetches the list once on mount, so it follows a refresh of Azure scope.
 */
export function useSubscriptionLabel(): (id: string | null | undefined) => string {
  const [names, setNames] = useState<Map<string, string>>(new Map());
  useEffect(() => {
    let live = true;
    api<{ subscriptions: SubscriptionRow[] }>("/subscriptions")
      .then((d) => {
        if (!live) return;
        const m = new Map<string, string>();
        for (const s of d.subscriptions || []) {
          if (s.id && s.name) m.set(s.id.toLowerCase(), s.name);
        }
        setNames(m);
      })
      .catch(() => {
        /* names are a convenience: ids stay visible */
      });
    return () => {
      live = false;
    };
  }, []);
  return (id) => (id ? (names.get(id.toLowerCase()) ?? id) : "?");
}
