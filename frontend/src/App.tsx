import { useQueryClient } from "@tanstack/react-query";
import { lazy, Suspense, useEffect, useState } from "react";
import { NavLink, Navigate, Route, Routes, useLocation } from "react-router-dom";
import { Loading } from "./components/ui";
import { session } from "./lib/api";
import { useMe } from "./lib/hooks";
import Login from "./pages/Login";

const page = (f: () => Promise<{ default: React.ComponentType }>) => lazy(f);
const GROUPS: [string, [string, string, React.ComponentType][]][] = [
  ["Analyse", [["/", "Overview", page(() => import("./pages/Overview"))], ["/datasets", "Datasets", page(() => import("./pages/Datasets"))], ["/traffic", "Traffic explorer", page(() => import("./pages/Traffic"))], ["/detections", "Threat detection", page(() => import("./pages/Detections"))], ["/monitor", "Traffic replay", page(() => import("./pages/Monitor"))]]],
  ["Investigate", [["/graph", "Network graph", page(() => import("./pages/Graph"))], ["/anomalies", "Anomaly analysis", page(() => import("./pages/Anomalies"))], ["/explain", "Explanations", page(() => import("./pages/Explain"))], ["/reports", "Reports", page(() => import("./pages/Reports"))]]],
  ["Research", [["/models", "Model registry", page(() => import("./pages/Models"))], ["/compare", "Model comparison", page(() => import("./pages/Compare"))], ["/experiments", "Experiments", page(() => import("./pages/Experiments"))]]],
];
const SettingsPage = page(() => import("./pages/Settings"));
const link = ({ isActive }: { isActive: boolean }) => `block rounded-[5px] px-3 py-1.5 ${isActive ? "bg-raised font-[600] text-ink" : "text-muted hover:text-ink"}`;

function Shell() {
  const me = useMe(), [open, setOpen] = useState(false), loc = useLocation();
  useEffect(() => { setOpen(false); window.scrollTo(0, 0); }, [loc.pathname]);
  return (
    <div className="min-h-dvh md:grid md:grid-cols-[212px_1fr]">
      <a href="#main" className="sr-only focus:not-sr-only focus:absolute focus:z-10 focus:bg-raised focus:p-3">Skip to content</a>
      <aside className="border-line max-md:border-b md:sticky md:top-0 md:h-dvh md:overflow-y-auto md:border-r">
        <div className="flex items-center justify-between px-5 py-4"><span className="text-[17px] font-[680] tracking-tight">GraphGuard AI</span><button className="btn md:hidden" aria-expanded={open} onClick={() => setOpen(!open)}>Menu</button></div>
        <nav aria-label="Main" className={`px-2 pb-4 ${open ? "" : "max-md:hidden"}`}>
          {GROUPS.map(([g, items]) => <div key={g} className="mb-4"><p className="px-3 pb-1 font-[600]">{g}</p>{items.map(([to, t]) => <NavLink key={to} to={to} end={to === "/"} className={link}>{t}</NavLink>)}</div>)}
          <div className="border-t border-line pt-3"><NavLink to="/settings" className={link}>Settings</NavLink><button className="block w-full px-3 py-1.5 text-left text-muted hover:text-ink" onClick={() => session.set(null)}>Sign out</button><p className="truncate px-3 pt-1 text-muted">{me.data?.email}</p></div>
        </nav>
      </aside>
      <main id="main" className="min-w-0"><Suspense fallback={<div className="p-9"><Loading what="page" /></div>}><Routes>
        {GROUPS.flatMap(([, i]) => i).map(([to, , C]) => <Route key={to} path={to} element={<C />} />)}<Route path="/settings" element={<SettingsPage />} /><Route path="*" element={<Navigate to="/" replace />} />
      </Routes></Suspense></main>
    </div>
  );
}
export default function App() {
  const [token, setToken] = useState(session.get()), qc = useQueryClient();
  useEffect(() => { const f = () => { setToken(session.get()); if (!session.get()) qc.clear(); }; window.addEventListener("graphguard-session", f); return () => window.removeEventListener("graphguard-session", f); }, [qc]);
  return token ? <Shell /> : <Login />;
}
