import { getSession } from "../api/client";
import { routeHref } from "../hooks/useRoute";

/** Shown wherever there is nothing to analyse yet: no graph loaded. */
export function GetStarted({ compact = false }: { compact?: boolean }) {
  const role = getSession()?.role ?? "viewer";
  const canUpload = role === "admin" || role === "analyst";
  return (
    <div className={`get-started ${compact ? "compact" : ""}`}>
      <h2>No data yet</h2>
      {canUpload ? (
        <>
          <ol>
            <li>
              <strong>Collect</strong> with SharpHound or AzureHound
              {role === "admin" && (
                <>
                  , or set up a collector under <a href={routeHref("admin", "collectors")}>Admin → Collectors</a>
                </>
              )}
              .
            </li>
            <li>
              <strong>Upload</strong> the .zip or .json files on the Data page.
            </li>
            <li>
              <strong>Rebuild the graph.</strong> Findings, paths and posture show up when it&apos;s done.
            </li>
          </ol>
          <p className="muted small-text">
            Just trying it out? <code>scripts/demo_data.py</code> in the repository makes a made-up environment to upload.
          </p>
          <a className="button-link primary" href={routeHref("data")}>
            Go to Data
          </a>
        </>
      ) : (
        <p className="muted">Someone with the analyst or admin role needs to upload collector data first.</p>
      )}
    </div>
  );
}
