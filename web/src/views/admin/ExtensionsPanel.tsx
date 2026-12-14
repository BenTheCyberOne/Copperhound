// Admin → Server: OpenGraph extension schemas (PUT /extensions). Collectors
// for other systems ship one; it says which of their relationships are
// attack paths and how their objects are drawn.

import { useEffect, useRef, useState } from "react";
import { api, errorMessage } from "../../api/client";
import type { ExtensionSummary } from "../../api/types";
import { useConfirm } from "../../components/ConfirmDialog";
import { useApp } from "../../state/AppContext";
import { useCatalog } from "../../state/CatalogContext";

export function ExtensionsPanel() {
  const { notify, track } = useApp();
  const { reloadKindStyles } = useCatalog();
  const [list, setList] = useState<ExtensionSummary[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const input = useRef<HTMLInputElement>(null);
  const [confirm, confirmDialog] = useConfirm();

  const load = () =>
    api.extensions().then(
      (r) => setList(r.extensions),
      (e) => setError(errorMessage(e)),
    );
  useEffect(() => {
    void load();
  }, []);

  const install = async (f: File) => {
    setError(null);
    let schema: unknown;
    try {
      schema = JSON.parse(await f.text());
    } catch {
      setError(`${f.name} is not JSON.`);
      return;
    }
    try {
      const r = await track(api.installExtension(schema));
      const x = r.extension;
      const kept = x.ignored.length ? ` Kept CopperHound's own setting for ${x.ignored.join(", ")}.` : "";
      notify(`${x.display_name || x.name} installed.${r.reanalysing ? " Re-analysing with its attack paths." : ""}${kept}`);
      reloadKindStyles();
      await load();
    } catch (e) {
      setError(errorMessage(e));
    }
  };

  const remove = async (x: ExtensionSummary) => {
    const ok = await confirm({
      title: `Remove ${x.display_name || x.name}?`,
      body: "Its relationships go back to the default attack-path setting; colours stay.",
      confirmLabel: "Remove",
      danger: true,
    });
    if (!ok) return;
    try {
      const r = await track(api.removeExtension(x.name));
      notify(`${x.display_name || x.name} removed.${r.reanalysing ? " Re-analysing." : ""}`);
      await load();
    } catch (e) {
      setError(errorMessage(e));
    }
  };

  if (!list) return error ? <p className="error">{error}</p> : null;
  return (
    <section className="card form-stack">
      <h2>Collector extensions</h2>
      <p className="muted small-text">
        Collectors for other systems (SCCM, SQL Server, GitHub…) ship a schema file that says which of their relationships are
        attack paths and how their objects look. Install it here, or drop it in with the data you upload.
      </p>
      {list.length > 0 ? (
        <table className="data-table compact">
          <thead>
            <tr>
              <th>Extension</th>
              <th className="num">Node / edge kinds</th>
              <th className="num">Attack paths</th>
              <th>Installed</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {list.map((x) => (
              <tr key={x.name}>
                <td>
                  {x.display_name || x.name}
                  {x.version && <span className="muted small-text"> {x.version}</span>}
                </td>
                <td className="num" title={`${x.node_kinds} node kinds, ${x.relationship_kinds} relationship kinds`}>
                  {x.node_kinds} / {x.relationship_kinds}
                </td>
                <td className="num" title={`${x.not_traversable} marked as not an attack path`}>
                  {x.traversable} of {x.traversable + x.not_traversable}
                </td>
                <td className="small-text">
                  {new Date(x.installed_at).toLocaleDateString()} {x.source === "upload" ? "(upload)" : ""}
                </td>
                <td>
                  <button type="button" className="link-btn small-text" onClick={() => void remove(x)}>
                    Remove
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      ) : (
        <p className="muted small-text">None installed. SCCM and SQL Server relationships work without one.</p>
      )}
      <div className="row gap">
        <button type="button" onClick={() => input.current?.click()}>
          Install schema file…
        </button>
        <input
          ref={input}
          type="file"
          accept=".json,application/json"
          hidden
          onChange={(e) => {
            const f = e.target.files?.[0];
            e.target.value = "";
            if (f) void install(f);
          }}
        />
      </div>
      {error && <p className="error">{error}</p>}
      {confirmDialog}
    </section>
  );
}
