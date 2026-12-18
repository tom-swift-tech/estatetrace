import { NavLink, Route, Routes } from "react-router-dom";
import { useEffect, useState } from "react";
import { api, ensureSession } from "./api";
import Inbox from "./pages/Inbox";
import Scope from "./pages/Scope";
import Resources from "./pages/Resources";
import ResourceDetail from "./pages/ResourceDetail";
import Compliance from "./pages/Compliance";
import Packs from "./pages/Packs";
import Exports from "./pages/Exports";
import Operations from "./pages/Operations";
import NetworkExposure from "./pages/NetworkExposure";
import Settings from "./pages/Settings";
import Overview from "./pages/Overview";
import Estate from "./pages/Estate";
import Violations from "./pages/Violations";
import Freshness from "./Freshness";

export default function App() {
  const [ready, setReady] = useState(false);

  useEffect(() => {
    (async () => {
      // A failed session must not leave the app on "Loading": api() fetches its own session.
      try {
        await ensureSession();
      } catch {
        /* the theme request below retries the session */
      }
      try {
        // Apply the server-validated custom properties through CSSOM: the CSP has no
        // 'unsafe-inline', so a <style> element would be blocked.
        const t = await api<{ vars?: Record<string, string> }>("/theme");
        for (const [name, value] of Object.entries(t.vars ?? {})) {
          if (name.startsWith("--et-")) document.documentElement.style.setProperty(name, value);
        }
      } catch {
        /* disconnected theme ok */
      }
      setReady(true);
    })();
  }, []);

  if (!ready) return <div className="main">Loading EstateTrace…</div>;

  return (
    <div className="shell">
      <aside className="sidebar">
        <div className="brand">EstateTrace</div>
        <nav className="nav">
          <NavLink to="/" end>
            Overview
          </NavLink>
          <NavLink to="/estate">Estate</NavLink>
          <NavLink to="/violations">Violations</NavLink>
          <div className="nav-group">Operations</div>
          <NavLink to="/inbox">Change inbox</NavLink>
          <NavLink to="/operations">ServiceNow ops</NavLink>
          <NavLink to="/compliance">Compliance</NavLink>
          <NavLink to="/network">Network exposure</NavLink>
          <NavLink to="/scope">Azure scope</NavLink>
          <NavLink to="/resources">Resources</NavLink>
          <NavLink to="/packs">Policy packs</NavLink>
          <NavLink to="/exports">Exports</NavLink>
          <NavLink to="/settings">Settings</NavLink>
        </nav>
      </aside>
      <div className="content">
        <header className="header">
          <Freshness />
        </header>
        <main className="main">
          <Routes>
            <Route path="/" element={<Overview />} />
            <Route path="/estate" element={<Estate />} />
            <Route path="/violations" element={<Violations />} />
            <Route path="/inbox" element={<Inbox />} />
            <Route path="/operations" element={<Operations />} />
            <Route path="/compliance" element={<Compliance />} />
            <Route path="/network" element={<NetworkExposure />} />
            <Route path="/scope" element={<Scope />} />
            <Route path="/resources" element={<Resources />} />
            <Route path="/resources/*" element={<ResourceDetail />} />
            <Route path="/packs" element={<Packs />} />
            <Route path="/exports" element={<Exports />} />
            <Route path="/settings" element={<Settings />} />
          </Routes>
        </main>
      </div>
    </div>
  );
}