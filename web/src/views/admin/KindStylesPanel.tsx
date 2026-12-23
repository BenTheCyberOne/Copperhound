// Admin → Server: shared node kind colours and icons (PUT /kind-styles), so
// custom (OpenGraph) kinds look the same for everyone.

import { useEffect, useState } from "react";
import { api, errorMessage } from "../../api/client";
import type { KindStyle } from "../../api/types";
import { kindColor } from "../../graph/kinds";
import { useApp } from "../../state/AppContext";
import { useCatalog } from "../../state/CatalogContext";
import { useUnsaved } from "./settingsGuard";

type Styles = Record<string, KindStyle>;

const same = (a?: KindStyle, b?: KindStyle) => JSON.stringify(a) === JSON.stringify(b);

/** The changes made on this page (`mine` against `base`) applied to what the server has now. */
function rebase(fresh: Styles, base: Styles, mine: Styles): Styles {
  const out = { ...fresh };
  for (const k of new Set([...Object.keys(base), ...Object.keys(mine)])) {
    const v = mine[k];
    if (same(base[k], v)) continue;
    if (v) out[k] = v;
    else delete out[k];
  }
  return out;
}

export function KindStylesPanel() {
  const { notify, track } = useApp();
  const { nodeKinds, reloadKindStyles, kindStylesVersion } = useCatalog();
  /** What the server had, and the same with this page's changes. */
  const [state, setState] = useState<{ base: Styles; styles: Styles } | null>(null);
  const [error, setError] = useState<string | null>(null);
  const styles = state?.styles ?? null;
  const setStyles = (f: (s: Styles) => Styles) => setState((st) => st && { ...st, styles: f(st.styles) });
  // Again after an extension brought its own colours, keeping unsaved changes.
  useEffect(() => {
    let live = true;
    api.kindStyles().then(
      (m) => {
        if (!live) return;
        setState((st) => ({ base: m, styles: st ? rebase(m, st.base, st.styles) : m }));
        setError(null);
      },
      (e: unknown) => live && setError(errorMessage(e)),
    );
    return () => {
      live = false;
    };
  }, [kindStylesVersion]);
  const dirty = state !== null && Object.keys({ ...state.base, ...state.styles }).some((k) => !same(state.base[k], state.styles[k]));
  const save = async (): Promise<boolean> => {
    if (!state) return true;
    try {
      // The whole map is replaced: start from what the server has now.
      const current = rebase(await track(api.kindStyles()), state.base, state.styles);
      const clean: Styles = {};
      for (const [k, v] of Object.entries(current)) {
        const s: KindStyle = {};
        if (v.color) s.color = v.color;
        if (v.icon?.trim()) s.icon = v.icon.trim();
        if (v.icon_name) s.icon_name = v.icon_name;
        if (s.color || s.icon) clean[k] = s;
      }
      const r = await track(api.saveKindStyles(clean));
      setState({ base: r, styles: r });
      reloadKindStyles();
      notify("Kind styles saved for everyone.");
      return true;
    } catch (e) {
      notify(errorMessage(e), "error");
      return false;
    }
  };
  useUnsaved("kind-styles", "Node kind styles", dirty, save, () => setStyles(() => state?.base ?? {}));
  if (!styles) return error ? <p className="error">Node kind styles could not be loaded: {error}</p> : null;
  const present = nodeKinds.filter((k) => k.count > 0).map((k) => k.name);
  const kinds = [...new Set([...present, ...Object.keys(styles)])].sort((a, b) => {
    const ca = nodeKinds.find((k) => k.name === a)?.custom ? 0 : 1;
    const cb = nodeKinds.find((k) => k.name === b)?.custom ? 0 : 1;
    return ca - cb || a.localeCompare(b);
  });
  const set = (k: string, patch: Partial<KindStyle>) => setStyles((s) => ({ ...s, [k]: { ...s[k], ...patch } }));
  return (
    <section className="card form-stack">
      <h2>Node kind styles</h2>
      <p className="muted small-text">
        Default colour and icon of each node kind for all users (custom OpenGraph kinds first). A user's own colour choice in
        Settings still wins in their browser. BloodHound's <code>/api/v2/custom-nodes</code> sets the same colours.
      </p>
      <div className="kind-style-grid">
        {kinds.map((k) => (
          <div key={k} className="kind-style-row">
            <input type="color" value={styles[k]?.color ?? kindColor(k)} onChange={(e) => set(k, { color: e.target.value })} aria-label={`${k} colour`} />
            <input
              className="kind-style-icon"
              value={styles[k]?.icon ?? ""}
              maxLength={4}
              placeholder="icon"
              onChange={(e) => set(k, { icon: e.target.value })}
              aria-label={`${k} icon`}
            />
            <span className="ellipsis">{k}</span>
            {(styles[k]?.color || styles[k]?.icon) && (
              <button
                type="button"
                className="link-btn small-text"
                onClick={() =>
                  setStyles((s) => {
                    const n = { ...s };
                    delete n[k];
                    return n;
                  })
                }
              >
                reset
              </button>
            )}
          </div>
        ))}
      </div>
      <div className="row gap">
        <button type="button" className="primary" disabled={!dirty} onClick={() => void save()}>
          Save styles
        </button>
        {dirty && (
          <button type="button" onClick={() => setStyles(() => state?.base ?? {})}>
            Discard changes
          </button>
        )}
      </div>
    </section>
  );
}
