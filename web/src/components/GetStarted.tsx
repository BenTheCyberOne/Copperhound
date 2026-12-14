import { useState } from "react";
import { api, errorMessage, getSession } from "../api/client";
import { openHelp } from "../help/events";
import { navigate, routeHref } from "../hooks/useRoute";
import { useApp } from "../state/AppContext";

/** Shown wherever there is nothing to analyse yet: no graph loaded. */
export function GetStarted({ compact = false }: { compact?: boolean }) {
  const { notify, track } = useApp();
  const role = getSession()?.role ?? "viewer";
  const canUpload = role === "admin" || role === "analyst";
  const [busy, setBusy] = useState(false);

  const loadDemo = async () => {
    setBusy(true);
    try {
      await track(api.loadDemo());
      notify("Made-up demo data is loading. Findings and paths appear when the rebuild is done.");
      navigate("data");
    } catch (e) {
      notify(errorMessage(e), "error");
    } finally {
      setBusy(false);
    }
  };

  const guide = (anchor: string, doc = "USER_GUIDE.md") => () => openHelp({ doc, anchor });

  if (!canUpload) {
    return (
      <div className={`get-started ${compact ? "compact" : ""}`}>
        <h2>No data yet</h2>
        <p className="muted">
          Someone with the analyst or admin role loads collector data first. Meanwhile, Help explains what you will see and how to read it.
        </p>
        <button type="button" onClick={() => openHelp({ tab: "start" })}>
          Open Help
        </button>
      </div>
    );
  }
  return (
    <div className={`get-started ${compact ? "compact" : ""}`}>
      <h2>No data yet</h2>
      {role === "admin" && (
        <p>
          <strong>Just looking?</strong> Load a made-up environment (one domain, 2,000 users) to try everything.{" "}
          <button type="button" className="primary" disabled={busy} onClick={() => void loadDemo()}>
            {busy ? "Loading…" : "Load demo data"}
          </button>
        </p>
      )}
      <p>
        <strong>Your own data</strong> in three steps:
      </p>
      <ol>
        <li>
          <strong>Collect.</strong>{" "}
          {role === "admin" ? (
            <>
              Point CopperHound at a domain controller (<a href={routeHref("admin", "collectors")}>Admin → Collectors</a>, LDAP targets:
              nothing to install), or run
            </>
          ) : (
            "Run"
          )}{" "}
          SharpHound (Active Directory) or AzureHound (Entra ID) and keep the files they write.{" "}
          <button type="button" className="link-btn" onClick={guide("", "DATA.md")}>
            What to collect
          </button>
        </li>
        <li>
          <strong>Upload</strong> the .zip or .json files on the Data page.
        </li>
        <li>
          <strong>Rebuild the graph.</strong> Findings, paths and posture show up when it's done, with a short checklist to get you started.
        </li>
      </ol>
      <div className="row gap wrap">
        <a className="button-link primary" href={routeHref("data")}>
          Go to Data
        </a>
        <button type="button" className="link-btn" onClick={guide("load-your-own-data")}>
          Loading data, step by step
        </button>
      </div>
      {role === "analyst" && <p className="muted small-text">An admin can also load demo data or set up a scheduled collector.</p>}
    </div>
  );
}
