import { Fragment, useState } from "react";
import { api } from "../../api/client";
import { SEVERITIES, type IdentityFactor, type IdentityRisk, type Node } from "../../api/types";
import { EnvironmentSelect } from "../../components/EnvironmentSelect";
import { KindBadge } from "../../components/KindBadge";
import { Pager } from "../../components/Pager";
import { EmptyState, StatusView } from "../../components/StatusView";
import { useAnalysis } from "../../hooks/useAnalysis";
import { useDebounced } from "../../hooks/useDebounced";
import { useEnvironment } from "../../hooks/useEnvironment";
import { navigate, routeHref } from "../../hooks/useRoute";
import { useApp } from "../../state/AppContext";
import { useCatalog } from "../../state/CatalogContext";
import { SEVERITY_LABEL, SeverityBadge } from "../findings/findingParts";

const PAGE = 50;

const BANDS: { value: string; label: string }[] = [
  { value: "", label: "All scores" },
  { value: "medium", label: "Medium and above (40+)" },
  { value: "high", label: "High and above (60+)" },
  { value: "critical", label: "Critical (80+)" },
];

/** Score out of 100 as a bar in the band's colour. */
export function ScoreBar({ r }: { r: Pick<IdentityRisk, "score" | "band" | "privilege" | "exposure"> }) {
  const score = r.score ?? 0;
  return (
    <div className="score-bar" title={`Privilege ${r.privilege ?? 0} + exposure ${r.exposure ?? 0}`}>
      <span className="score-num num">{score}</span>
      <div className="score-track" role="presentation">
        <div className={`score-fill sev-${r.band ?? "low"}`} style={{ width: `${score}%` }} />
      </div>
    </div>
  );
}

/** One factor: label (findings link to their page) and the points it adds. */
export function FactorLine({ f }: { f: IdentityFactor }) {
  const finding = f.part === "exposure" && f.severity;
  const label = finding ? <a href={routeHref("findings", f.id)}>{f.label}</a> : f.label;
  const note = f.counted === f.points ? "" : f.counted === 0 ? (f.part === "privilege" ? "not counted: a larger factor applies" : "exposure is capped at 50") : `capped from +${f.points}`;
  return (
    <li className={`factor ${f.counted === 0 ? "muted" : ""}`}>
      <span className="factor-points num">+{f.counted}</span>
      <span>
        {f.severity && <SeverityBadge severity={f.severity} />} {label}
        {note && <span className="muted small-text"> · {note}</span>}
      </span>
    </li>
  );
}

export function FactorList({ factors }: { factors: IdentityFactor[] }) {
  const priv = factors.filter((f) => f.part === "privilege");
  const exp = factors.filter((f) => f.part === "exposure");
  return (
    <div className="factor-cols">
      <div>
        <h4>Privilege</h4>
        {priv.length === 0 ? <p className="muted small-text">No path to Tier Zero and no admin rights found.</p> : <ul className="factors">{priv.map((f) => <FactorLine key={f.id} f={f} />)}</ul>}
      </div>
      <div>
        <h4>Exposure</h4>
        {exp.length === 0 ? <p className="muted small-text">In no open finding.</p> : <ul className="factors">{exp.map((f) => <FactorLine key={f.id} f={f} />)}</ul>}
      </div>
    </div>
  );
}

/** Identities ranked by risk score (GET /identities). */
export function IdentitiesView() {
  const { generation } = useCatalog();
  const { loadResult, select, store } = useApp();
  const [env, setEnv, envs] = useEnvironment(generation);
  // High and critical first: any path to Tier Zero makes an identity at least
  // medium, so in most environments nearly everyone is medium.
  const [band, setBand] = useState("high");
  const [kind, setKind] = useState("");
  const [search, setSearch] = useState("");
  const [offset, setOffset] = useState(0);
  const [open, setOpen] = useState<Set<number>>(new Set());
  const q = useDebounced(search.trim(), 300);
  const state = useAnalysis(
    () => api.identities({ env, band, kind, q, offset, limit: PAGE }),
    `identities|${generation}|${env}|${band}|${kind}|${q}|${offset}`,
  );
  const d = state.data;
  const filter = <T,>(set: (v: T) => void) => (v: T) => {
    set(v);
    setOffset(0);
  };

  const show = (n: Node) => {
    navigate("explore");
    if (store.has(n.id)) select(n.id);
    else loadResult({ nodes: [n], edges: [], truncated: false, elapsed_ms: 0 }, { forceMerge: true, select: n.id });
  };
  const toggle = (id: number) =>
    setOpen((cur) => {
      const next = new Set(cur);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });

  return (
    <div className="view-page">
      <header className="view-head">
        <div>
          <h1>Identities</h1>
          <p className="muted">
            Accounts and computers ranked by risk: what an attacker gets with them, plus the open findings they appear in.
          </p>
        </div>
        <div className="head-actions">
          <button type="button" onClick={state.reload} disabled={state.loading}>
            Refresh
          </button>
        </div>
      </header>

      <StatusView state={state} what="identity risk scores" />
      {d && (
        <>
          <div className="sev-cards" role="group" aria-label="Identities per band">
            {SEVERITIES.map((s) => (
              <button
                key={s}
                type="button"
                className={`sev-card sev-${s} ${band === s ? "on" : ""}`}
                aria-pressed={band === s}
                title={s === "low" ? "Show all scores" : `Show ${SEVERITY_LABEL[s].toLowerCase()} and above`}
                onClick={() => filter(setBand)(band === s || s === "low" ? "" : s)}
              >
                <span className="sev-card-count">{d.bands[s].toLocaleString()}</span>
                <span className="sev-card-label">{SEVERITY_LABEL[s]}</span>
              </button>
            ))}
          </div>

          <div className="filter-bar">
            <input type="search" placeholder="Search names…" aria-label="Search identities" value={search} onChange={(e) => filter(setSearch)(e.target.value)} />
            <EnvironmentSelect value={env} onChange={filter(setEnv)} list={envs} title="Show only identities in one domain or tenant" />
            <select aria-label="Kind" value={kind} onChange={(e) => filter(setKind)(e.target.value)}>
              <option value="">All kinds</option>
              {d.kinds.map((k) => (
                <option key={k.kind} value={k.kind}>
                  {k.kind} ({k.count.toLocaleString()})
                </option>
              ))}
            </select>
            <select aria-label="Band" value={band} onChange={(e) => filter(setBand)(e.target.value)}>
              {BANDS.map((b) => (
                <option key={b.value} value={b.value}>
                  {b.label}
                </option>
              ))}
            </select>
            <span className="muted small-text">
              {d.total.toLocaleString()} of {d.scored.toLocaleString()} scored · {Math.round(d.computed_ms)} ms
            </span>
          </div>
          {band === "high" && (
            <p className="muted small-text">
              Showing high and critical. {d.bands.medium.toLocaleString()} more are medium (any path to Tier Zero counts as at least medium) and{" "}
              {d.bands.low.toLocaleString()} low.{" "}
              <button type="button" className="link-btn" onClick={() => filter(setBand)("")}>
                Show everyone
              </button>
            </p>
          )}
          <details className="advanced identities-help">
            <summary>How scores work</summary>
            <p>
              <strong>Privilege</strong> (up to 50) is the largest of: Tier Zero 50, a path to Tier Zero 45 (5 less per
              extra step, at least 20), admin on Tier 1 (servers) 25, admin on Tier 2 (workstations) 10.{" "}
              <strong>Exposure</strong> (up to 50) adds 25, 15, 8 or 3 for each open critical, high, medium or low
              finding the identity is in. Accepted findings don't count. Bands: critical 80+, high 60+, medium 40+; any path
              to Tier Zero is at least medium.
            </p>
          </details>

          {d.scored === 0 ? (
            <EmptyState title="No identity has a score">No enabled account or computer is privileged or in an open finding.</EmptyState>
          ) : d.items.length === 0 ? (
            <EmptyState title="No identity matches the filters" />
          ) : (
            <div className="table-card">
              <table className="data-table identities-table">
                <thead>
                  <tr>
                    <th className="num">#</th>
                    <th>Identity</th>
                    <th>Score</th>
                    <th className="num wide-only">Privilege</th>
                    <th className="num wide-only">Exposure</th>
                    <th>Main reasons</th>
                  </tr>
                </thead>
                <tbody>
                  {d.items.map((r, i) => {
                    const main = r.factors.filter((f) => f.counted > 0).slice(0, 3);
                    const isOpen = open.has(r.id);
                    return (
                      <Fragment key={r.id}>
                        <tr>
                          <td className="num muted">{d.offset + i + 1}</td>
                          <td>
                            <KindBadge kind={r.kind} dotOnly />{" "}
                            <button type="button" className="link-btn entity-link" onClick={() => show(r)} title="Show on the canvas">
                              {r.name}
                            </button>
                            {r.tier0 && <span className="tag tier0 small-tag">Tier Zero</span>}
                          </td>
                          <td>
                            <ScoreBar r={r} />
                          </td>
                          <td className="num wide-only">{r.privilege}</td>
                          <td className="num wide-only">{r.exposure}</td>
                          <td>
                            <span className="small-text reasons-text">{main.map((f) => f.label).join(" · ")}</span>{" "}
                            <button type="button" className="link-btn small-text" aria-expanded={isOpen} onClick={() => toggle(r.id)}>
                              {isOpen ? "hide" : `all ${r.factors.length}`}
                            </button>
                          </td>
                        </tr>
                        {isOpen && (
                          <tr className="detail-row">
                            <td />
                            <td colSpan={5}>
                              <FactorList factors={r.factors} />
                            </td>
                          </tr>
                        )}
                      </Fragment>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
          <Pager offset={d.offset} total={d.total} page={PAGE} onChange={setOffset} />
        </>
      )}
    </div>
  );
}
