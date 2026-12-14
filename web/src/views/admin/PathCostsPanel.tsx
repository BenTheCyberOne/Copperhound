// Admin → Server: per-edge-kind path costs for the "least effort" and
// "stealthiest" path searches (GET/PUT /path-costs). An empty field uses the
// built-in default shown as its placeholder.

import { useEffect, useMemo, useState } from "react";
import { api, errorMessage } from "../../api/client";
import type { CostProfile, PathCosts } from "../../api/types";
import { useApp } from "../../state/AppContext";
import { useUnsaved } from "./settingsGuard";

const PROFILES: CostProfile[] = ["effort", "stealth"];
type Draft = Record<CostProfile, Record<string, string>>;

const toDraft = (c: PathCosts): Draft => ({
  effort: Object.fromEntries(Object.entries(c.overrides.effort ?? {}).map(([k, v]) => [k, String(v)])),
  stealth: Object.fromEntries(Object.entries(c.overrides.stealth ?? {}).map(([k, v]) => [k, String(v)])),
});

export function PathCostsPanel() {
  const { notify, track } = useApp();
  const [costs, setCosts] = useState<PathCosts | null>(null);
  const [draft, setDraft] = useState<Draft>({ effort: {}, stealth: {} });
  const [filter, setFilter] = useState("");
  const [onlyChanged, setOnlyChanged] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);

  useEffect(() => {
    api.pathCosts().then(
      (c) => {
        setCosts(c);
        setDraft(toDraft(c));
      },
      (e: unknown) => setLoadError(errorMessage(e)),
    );
  }, []);

  const kinds = useMemo(() => {
    if (!costs) return [];
    const all = new Set([...Object.keys(costs.defaults.effort), ...Object.keys(costs.defaults.stealth)]);
    return [...all].sort((a, b) => a.localeCompare(b, undefined, { numeric: true }));
  }, [costs]);

  const savedDraft = costs ? toDraft(costs) : null;
  const norm = (d: Draft) => JSON.stringify(PROFILES.map((p) => Object.entries(d[p]).filter(([, v]) => v.trim() !== "").sort()));
  const dirty = !!savedDraft && norm(draft) !== norm(savedDraft);
  const max = costs?.max ?? 0;
  const invalid = (v: string) => v.trim() !== "" && !(/^\d+$/.test(v.trim()) && Number(v) <= max);
  const anyInvalid = PROFILES.some((p) => Object.values(draft[p]).some(invalid));

  const save = async (): Promise<boolean> => {
    if (!costs) return true;
    if (anyInvalid) {
      setError(`Costs must be whole numbers from 0 to ${max}.`);
      return false;
    }
    const body = {
      effort: Object.fromEntries(Object.entries(draft.effort).filter(([, v]) => v.trim() !== "").map(([k, v]) => [k, Number(v)])),
      stealth: Object.fromEntries(Object.entries(draft.stealth).filter(([, v]) => v.trim() !== "").map(([k, v]) => [k, Number(v)])),
    };
    try {
      const r = await track(api.savePathCosts(body));
      const next = { ...costs, overrides: r.overrides };
      setCosts(next);
      setDraft(toDraft(next));
      setError(null);
      notify("Path costs saved. They apply to the next path search.");
      return true;
    } catch (e) {
      setError(errorMessage(e));
      return false;
    }
  };
  useUnsaved("path-costs", "Path costs", dirty, save, () => savedDraft && setDraft(savedDraft));

  if (loadError) {
    return (
      <section className="card form-stack">
        <h2>Path costs</h2>
        <p className="error">{loadError}</p>
      </section>
    );
  }
  if (!costs) return null;

  const changed = (k: string) => PROFILES.some((p) => (draft[p][k] ?? "").trim() !== "");
  const q = filter.trim().toLowerCase();
  const rows = kinds.filter((k) => (!q || k.toLowerCase().includes(q)) && (!onlyChanged || changed(k)));
  const overrideCount = kinds.filter(changed).length;

  const set = (p: CostProfile, k: string, v: string) => setDraft((d) => ({ ...d, [p]: { ...d[p], [k]: v } }));

  return (
    <section className="card form-stack">
      <div className="section-head">
        <h2>Path costs</h2>
        <span className={`tag ${overrideCount > 0 ? "ok" : "off"}`}>{overrideCount > 0 ? `${overrideCount} changed` : "defaults"}</span>
      </div>
      <p className="muted small-text">
        What each step costs in <strong>Least effort</strong> and <strong>Stealthiest</strong> path searches and in Cheapest routes
        to Tier Zero. Lower is easier or quieter; 0 makes a step free (as for group membership). Leave a field empty to use the
        default shown in it. <code>HasSession</code> also gets an extra cost for how long ago the session was seen. Costs are 0–
        {max}; kinds without a default (custom OpenGraph kinds) cost {costs.default_custom}.
      </p>
      <div className="row gap wrap">
        <input type="search" placeholder="Filter edge kinds…" value={filter} onChange={(e) => setFilter(e.target.value)} aria-label="Filter edge kinds" />
        <label className="toggle">
          <input type="checkbox" checked={onlyChanged} onChange={(e) => setOnlyChanged(e.target.checked)} />
          Changed only
        </label>
      </div>
      <div className="table-card cost-table">
        <table className="data-table compact">
          <thead>
            <tr>
              <th>Edge kind</th>
              <th className="num">Least effort</th>
              <th className="num">Stealthiest</th>
            </tr>
          </thead>
          <tbody>
            {rows.map((k) => (
              <tr key={k}>
                <td>
                  <code>{k}</code>
                </td>
                {PROFILES.map((p) => {
                  const v = draft[p][k] ?? "";
                  return (
                    <td key={p} className="num">
                      <input
                        className={`cost-input${invalid(v) ? " invalid" : ""}`}
                        inputMode="numeric"
                        aria-label={`${k} ${p === "effort" ? "least effort" : "stealthiest"} cost`}
                        aria-invalid={invalid(v)}
                        placeholder={String(costs.defaults[p][k] ?? costs.default_custom)}
                        value={v}
                        onChange={(e) => set(p, k, e.target.value)}
                      />
                    </td>
                  );
                })}
              </tr>
            ))}
            {rows.length === 0 && (
              <tr>
                <td colSpan={3} className="muted">
                  No edge kinds match.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
      {anyInvalid && <p className="error small-text">Costs must be whole numbers from 0 to {max}.</p>}
      {error && <p className="error">{error}</p>}
      <div className="row gap wrap">
        <button type="button" className="primary" onClick={() => void save()} disabled={!dirty || anyInvalid}>
          Save path costs
        </button>
        {dirty && (
          <button type="button" onClick={() => savedDraft && setDraft(savedDraft)}>
            Discard changes
          </button>
        )}
        {overrideCount > 0 && (
          <button type="button" onClick={() => setDraft({ effort: {}, stealth: {} })}>
            Reset all to defaults
          </button>
        )}
      </div>
    </section>
  );
}
