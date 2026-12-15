import { useEffect, useRef, useState, type MouseEvent } from "react";
import { api, errorMessage, getSession, onForbidden, onUnauthorized, type Session } from "./api/client";
import { BottomDock } from "./components/BottomDock";
import { DetailsDrawer } from "./components/DetailsDrawer";
import { Login } from "./components/Login";
import { NavRail } from "./components/NavRail";
import { Notices } from "./components/Notices";
import { NotFound } from "./components/StatusView";
import { Sidebar } from "./components/Sidebar";
import { Tier0UnmarkDialog } from "./components/Tier0UnmarkDialog";
import { TopBar } from "./components/TopBar";
import { GraphCanvas } from "./graph/GraphCanvas";
import { readLocal, writeLocal } from "./hooks/localStore";
import { navigate, useRoute } from "./hooks/useRoute";
import { SettingsDialog } from "./settings/SettingsDialog";
import { SettingsProvider } from "./settings/SettingsContext";
import { AppProvider, useApp } from "./state/AppContext";
import { CatalogProvider, useCatalog } from "./state/CatalogContext";
import { FixListProvider, flushFixLists } from "./state/FixListContext";
import { SessionProvider } from "./state/SessionContext";
import { ZonesProvider } from "./state/ZonesContext";
import { ZoneDialogs } from "./views/zones/AddToZoneDialog";
import { AccountView } from "./views/AccountView";
import { AdminView } from "./views/admin/AdminView";
import { AlertsView } from "./views/AlertsView";
import { FilterView } from "./views/filter/FilterView";
import { ReportsView } from "./views/ReportsView";
import { DataView } from "./views/DataView";
import { DetectionView } from "./views/DetectionView";
import { UploadOnlyView } from "./views/UploadOnlyView";
import { FindingsView } from "./views/findings/FindingsView";
import { IdentitiesView } from "./views/identities/IdentitiesView";
import { PostureView } from "./views/posture/PostureView";
import { RemediationView } from "./views/remediation/RemediationView";
import { ZonesView } from "./views/zones/ZonesView";

const NODES_TABLE_KEY = "copperhound.canvasTableOpen";

/** Signed in without a deep link: the address had no view in it. */
const noViewInHash = () => /^#?\/?$/.test(window.location.hash);

function Workspace({ onLogout, onSignedOut }: { onLogout: () => void; onSignedOut: (notice: string) => void }) {
  const { openSettings, notify } = useApp();
  const { health } = useCatalog();
  const route = useRoute();
  // Where the user was before a #/settings link, to return there instead of to Explore.
  const lastHash = useRef<string | null>(null);
  // With a graph loaded, a plain sign-in lands on Findings (the headline and what to fix)
  // rather than on an empty canvas; deep links are left alone.
  const landing = useRef(noViewInHash());
  useEffect(() => {
    if (!landing.current || !health) return;
    landing.current = false;
    if (health.graph_loaded && noViewInHash()) navigate("findings");
  }, [health]);
  const [nodesTable, setNodesTable] = useState(() => readLocal(NODES_TABLE_KEY, false));
  const toggleNodesTable = (open: boolean) => {
    setNodesTable(open);
    writeLocal(NODES_TABLE_KEY, open);
  };

  // Any 403 (role too low) shows the server's message, wherever it came from.
  useEffect(() => {
    onForbidden((message) => notify(message, "error"));
    return () => onForbidden(null);
  }, [notify]);

  // #/settings or #/settings/<section> opens the preferences dialog over the page the
  // user was on (Explore when the link was opened directly).
  useEffect(() => {
    const m = /^#\/settings(?:\/(appearance|filters|layout|behaviour))?/.exec(window.location.hash);
    if (m) {
      openSettings((m[1] as "appearance" | "filters" | "layout" | "behaviour" | undefined) ?? "appearance");
      const back = lastHash.current ?? "#/explore";
      window.history.replaceState(null, "", back);
      window.dispatchEvent(new HashChangeEvent("hashchange"));
    } else {
      lastHash.current = window.location.hash || "#/explore";
    }
  }, [route, openSettings]);
  useGlobalKeys();
  const explore = route.view === "explore" && !route.notFound;
  const skipToContent = (e: MouseEvent) => {
    e.preventDefault();
    document.querySelector<HTMLElement>(explore ? "main.center" : "main.view")?.focus();
  };
  return (
    <div className="app">
      {/* Hash routing: a plain #main link would change the page, so move focus by hand. */}
      <a href="#main" className="skip-link" onClick={skipToContent}>
        Skip to content
      </a>
      <TopBar onLogout={onLogout} />
      <div className="shell">
        <NavRail route={route} />
        {/* Explore stays mounted (canvas, tabs, editor state) while other views are open. */}
        <div className="workspace" hidden={!explore}>
          <Sidebar />
          <main className="center" tabIndex={-1}>
            <GraphCanvas active={explore} tableOpen={nodesTable} onToggleTable={toggleNodesTable} />
            <BottomDock nodesOpen={nodesTable} onCloseNodes={() => toggleNodesTable(false)} />
          </main>
          <DetailsDrawer />
        </div>
        {!explore && (
          <main className="view" aria-label={route.notFound ? "Page not found" : route.view} tabIndex={-1}>
            {route.notFound && <NotFound />}
            {route.view === "filter" && <FilterView />}
            {route.view === "findings" && <FindingsView findingId={route.id} />}
            {route.view === "identities" && <IdentitiesView />}
            {route.view === "detection" && <DetectionView />}
            {route.view === "remediation" && <RemediationView />}
            {route.view === "posture" && <PostureView route={route} />}
            {route.view === "zones" && <ZonesView zoneId={route.id} />}
            {route.view === "data" && <DataView section={route.id} />}
            {route.view === "reports" && <ReportsView />}
            {route.view === "alerts" && <AlertsView />}
            {route.view === "account" && <AccountView onSignedOut={onSignedOut} />}
            {route.view === "admin" && <AdminView section={route.id} params={route.params} />}
          </main>
        )}
      </div>
      <Notices />
      <SettingsDialog />
      <Tier0UnmarkDialog />
    </div>
  );
}

/** Typing in a field (or a code editor) keeps its keys; shortcuts only apply elsewhere. */
function isTyping(target: EventTarget | null): boolean {
  if (!(target instanceof HTMLElement)) return false;
  if (target.isContentEditable) return true;
  return target.closest("input, textarea, select") !== null;
}

/**
 * Global shortcuts: "/" and Ctrl+K (Cmd+K) focus the search box, "?" opens Help.
 * Not while typing, and not while a dialog is open.
 */
function useGlobalKeys() {
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.defaultPrevented || e.isComposing || isTyping(e.target)) return;
      if (document.querySelector("dialog[open]")) return;
      const search = () => document.querySelector<HTMLInputElement>(".global-search input");
      if ((e.key === "k" || e.key === "K") && (e.ctrlKey || e.metaKey) && !e.altKey && !e.shiftKey) {
        const input = search();
        if (!input) return;
        e.preventDefault();
        input.focus();
        input.select();
        return;
      }
      if (e.ctrlKey || e.metaKey || e.altKey) return;
      if (e.key === "/") {
        const input = search();
        if (!input) return;
        e.preventDefault();
        input.focus();
        input.select();
      } else if (e.key === "?") {
        e.preventDefault();
        window.dispatchEvent(new CustomEvent("copperhound:help"));
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);
}

export function App() {
  const [user, setUser] = useState<Pick<Session, "username" | "role"> | null>(() => getSession());
  const [loginNotice, setLoginNotice] = useState<string | null>(null);

  const [ssoPending, setSsoPending] = useState(false);
  const redeemed = useRef(new Set<string>());

  useEffect(() => {
    onUnauthorized(() => {
      setUser(null);
      setLoginNotice("Your session has expired. Please sign in again.");
    });
  }, []);

  // SSO callback: the server redirects to /#/sso?code=… after the IdP sign-in. The code is
  // single-use and short-lived, so redeem it at once and drop it from the URL and history.
  useEffect(() => {
    const handle = () => {
      const m = /^#\/sso(?:\?(.*))?$/.exec(window.location.hash);
      if (!m) return;
      const code = new URLSearchParams(m[1] ?? "").get("code");
      window.history.replaceState(null, "", window.location.pathname + window.location.search);
      if (!code || redeemed.current.has(code)) return;
      redeemed.current.add(code);
      setSsoPending(true);
      api.oidcExchange(code).then(
        (res) => {
          const target = typeof res.return_to === "string" && /^\/(?![/\\])/.test(res.return_to) ? res.return_to : "/";
          window.history.replaceState(null, "", target);
          window.dispatchEvent(new HashChangeEvent("hashchange"));
          setUser({ username: res.username, role: res.role });
          setLoginNotice(null);
        },
        (e: unknown) => {
          setUser(null);
          setLoginNotice(`Single sign-on failed: ${errorMessage(e)}. Please try again.`);
        },
      ).finally(() => setSsoPending(false));
    };
    handle();
    window.addEventListener("hashchange", handle);
    return () => window.removeEventListener("hashchange", handle);
  }, []);

  const logout = () => {
    // Save a pending fix list change while the session still works.
    void flushFixLists()
      .then(() => api.logout())
      .finally(() => {
        setUser(null);
        setLoginNotice(null);
      });
  };

  return (
    <SettingsProvider>
      {user === null || ssoPending ? (
        <Login
          notice={loginNotice}
          ssoPending={ssoPending}
          onLoggedIn={(username, role) => {
            setUser({ username, role });
            setLoginNotice(null);
          }}
        />
      ) : user.role === "uploader" ? (
        <UploadOnlyView username={user.username} onLogout={logout} />
      ) : (
        <CatalogProvider key={user.username}>
          <SessionProvider username={user.username} role={user.role}>
            <ZonesProvider>
              <FixListProvider username={user.username}>
                <AppProvider>
                  <Workspace
                    onLogout={logout}
                    onSignedOut={(notice) => {
                      setUser(null);
                      setLoginNotice(notice);
                    }}
                  />
                  <ZoneDialogs />
                </AppProvider>
              </FixListProvider>
            </ZonesProvider>
          </SessionProvider>
        </CatalogProvider>
      )}
    </SettingsProvider>
  );
}
