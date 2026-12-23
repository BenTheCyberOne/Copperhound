import { useMemo, useState } from "react";
import { api } from "../../api/client";
import { KIND_CATEGORIES, SEVERITIES, type Finding, type Severity, type SeverityCounts } from "../../api/types";
import { postureGrade } from "../../util/grade";
import { EmptyState, StatusView } from "../../components/StatusView";
import { useAnalysis } from "../../hooks/useAnalysis";
import { routeHref } from "../../hooks/useRoute";
import { useCatalog } from "../../state/CatalogContext";
import { FindingDetailView } from "./FindingDetailView";
import { NotCheckedNote } from "./NotCheckedNote";
import { NotEvaluatedNotice } from "./NotEvaluatedNotice";
import { ImpactBar, MitreChips, SEVERITY_LABEL, SEVERITY_RANK, SeverityBadge } from "./findingParts";
import { EnvironmentSelect } from "../../components/EnvironmentSelect";
import { useEnvironment } from "../../hooks/useEnvironment";
import { Term } from "../../components/Term";
import { pctText } from "../../util/format";
import { GLOSSARY } from "../../util/glossary";
import { Checklist } from "../../help/Checklist";
import { AcceptedRegister } from "./AcceptedRegister";

/** What cuts the most exposure: practices (kinds of access), measured by simulation. */
function LeversBox({ generation }: { generation: number | null }) {
  const levers = useAnalysis(() => api.zoneLevers("tier0"), `levers|${generation}`);
  const shown = (levers.data?.levers ?? []).filter((l) => l.percent >= 1).slice(0, 3);
  if (shown.length === 0) return null;
  return (
    <section className="card levers-box" aria-labelledby="levers-title">
      <h2 id="levers-title">
        What cuts the most <Term k="exposure">exposure</Term>
      </h2>
      <p className="muted small-text">
        Single findings often cut little on their own, because principals have other routes. These <Term k="lever">practices</Term> remove a
        whole kind of access everywhere (measured by simulating it):
      </p>
      <ul>
        {shown.map((l) => (
          <li key={l.kind}>
            <strong>{l.action}</strong>: {pctText(l.percent)} of exposure ({l.principals_cut.toLocaleString()} principals lose every path)
          </li>
        ))}
      </ul>
      <a href={routeHref("remediation")}>Plan the fixes (Remediation)</a>
    </section>
  );
}

/** The headline above the list: hygiene, share of principals that reach Tier Zero, report link.
 * Hygiene is the live score (accepted risks count at once, as on Posture), not the last snapshot's. */
function SummaryStrip({ refresh, open, unchecked }: { refresh: string; open?: SeverityCounts; unchecked: number }) {
  const { generation } = useCatalog();
  const posture = useAnalysis(api.posture, `posture|${generation}`);
  const compliance = useAnalysis(api.compliance, `compliance|${generation}|${refresh}`);
  const last = posture.data?.[posture.data.length - 1];
  if (!last) return null;
  const hygiene = compliance.data?.hygiene ?? last.scores?.hygiene;
  const grade = open ? postureGrade(last.tier0, last.exposure_percent, open.critical, open.high) : null;
  return (
    <div className="summary-strip" role="group" aria-label="Summary">
      {grade && (
        <a className="summary-item" href={routeHref("reports")} title={`Posture grade ${grade.letter}: ${grade.why}.${unchecked > 0 ? ` Leaves out ${unchecked} that could not be checked.` : ""} The report leads with this grade.`}>
          <span className={`summary-value grade grade-${grade.letter === "-" ? "none" : grade.letter.toLowerCase()}`}>{grade.letter}</span>
          <span className="summary-label">
            posture <Term k="grade">grade</Term>
            {unchecked > 0 && <span className="warn-text"> · {unchecked} not checked</span>}
          </span>
        </a>
      )}
      {hygiene !== undefined && (
        <a className="summary-item" href={routeHref("posture")} title="Hygiene score: share of checked findings with nothing open, weighted by severity (Posture)">
          <span className="summary-value">{Math.round(hygiene)}</span>
          <span className="summary-label">
            <Term k="hygiene">hygiene score</Term> /100 (higher is better)
          </span>
        </a>
      )}
      <a className="summary-item" href={routeHref("zones", "tier0")} title="See who can reach Tier Zero and the choke points (Tier Zero page)">
        <span className={`summary-value ${last.exposure_percent > 0 ? "warn-text" : "ok-text"}`}>{pctText(last.exposure_percent)}</span>
        <span className="summary-label">
          of <Term k="principals">principals</Term> can reach <Term k="tier0">Tier Zero</Term>
          <span className="muted" title="Enabled principals outside Tier Zero (Tier Zero itself is the target, so Identities counts a few more)">
            {" "}
            · {last.exposed_principals.toLocaleString()} of {last.total_principals.toLocaleString()} outside Tier Zero
          </span>
        </span>
      </a>
      <span className="spacer" />
      <a className="button-link primary" href={routeHref("reports")}>
        Get report
      </a>
    </div>
  );
}

type SortKey = "severity" | "title" | "count" | "exposure" | "category";

const cut = (f: Finding) => f.exposure?.principals_cut ?? -1;
const through = (f: Finding) => f.exposure?.principals_through ?? -1;

/** The server's ranking: severity, then principals cut off, then principals that can use the finding. */
const compare: Record<SortKey, (a: Finding, b: Finding) => number> = {
  severity: (a, b) => SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity] || cut(b) - cut(a) || through(b) - through(a) || b.count - a.count,
  title: (a, b) => a.title.localeCompare(b.title),
  count: (a, b) => a.count - b.count,
  exposure: (a, b) => cut(a) - cut(b) || through(a) - through(b),
  category: (a, b) => a.category.localeCompare(b.category),
};

export function FindingsView({ findingId }: { findingId: string | null }) {
  if (findingId) return <FindingDetailView key={findingId} id={findingId} />;
  return <FindingsList />;
}

function FindingsList() {
  const { generation } = useCatalog();
  const [env, setEnv, envs] = useEnvironment(generation);
  const state = useAnalysis(() => api.findings(env), `findings|${generation}|${env}`);
  const [severities, setSeverities] = useState<Set<Severity>>(new Set());
  const [category, setCategory] = useState("");
  const [kind, setKind] = useState("");
  const [status, setStatus] = useState<"open" | "accepted" | "all">("open");
  const [search, setSearch] = useState("");
  const [sort, setSort] = useState<{ key: SortKey; desc: boolean }>({ key: "severity", desc: false });

  const findings = state.data?.findings;
  const unchecked = state.data?.not_evaluated ?? [];
  const rows = useMemo(() => {
    const q = search.trim().toLowerCase();
    const list = (findings ?? []).filter(
      (f) =>
        (severities.size === 0 || severities.has(f.severity)) &&
        (!category || f.category === category) &&
        (!kind || f.kind === kind) &&
        // Accepted risks: findings accepted as a whole or with items accepted one by one.
        (status === "all" || (status === "accepted" ? !!f.accepted || (f.accepted_items ?? 0) > 0 : !f.accepted)) &&
        (!q || [f.title, f.description, f.id, ...f.mitre].some((s) => s.toLowerCase().includes(q))),
    );
    const cmp = compare[sort.key];
    return list.sort((a, b) => (sort.desc ? -cmp(a, b) : cmp(a, b)));
  }, [findings, severities, category, kind, status, search, sort]);

  const toggleSeverity = (s: Severity) =>
    setSeverities((cur) => {
      const next = new Set(cur);
      if (next.has(s)) next.delete(s);
      else next.add(s);
      return next;
    });

  const th = (key: SortKey, label: string, className = "", title?: string) => (
    <th className={className} aria-sort={sort.key === key ? (sort.desc ? "descending" : "ascending") : "none"}>
      <button type="button" className="th-btn" title={title} onClick={() => setSort((s) => ({ key, desc: s.key === key ? !s.desc : key !== "severity" && key !== "title" && key !== "category" }))}>
        {label} {sort.key === key ? (sort.desc ? "▼" : "▲") : ""}
      </button>
    </th>
  );

  return (
    <div className="view-page">
      <header className="view-head">
        <div>
          <h1>Findings</h1>
          <p className="muted">
            Misconfigurations detected in the loaded graph, ranked by severity, then by how many principals would lose every path
            to Tier Zero if fixed, then by how many can use them.
          </p>
        </div>
        <div className="head-actions">
          <button type="button" onClick={state.reload} disabled={state.loading}>
            Refresh
          </button>
        </div>
      </header>

      <SummaryStrip
        refresh={state.data ? `${state.data.accepted_count ?? 0}|${state.data.findings.reduce((n, f) => n + (f.accepted_items ?? 0), 0)}` : ""}
        open={env ? undefined : state.data?.summary}
        unchecked={unchecked.length}
      />
      <StatusView state={state} what="findings" />
      <NotEvaluatedNotice items={unchecked}>
        Unknown does not mean fixed: the list and counts below leave this out. Posture and alerts use the last known result, if there is one.
      </NotEvaluatedNotice>
      {state.data && !env && (
        <>
          <Checklist topFinding={state.data.findings.find((x) => !x.accepted)?.id ?? null} />
          <LeversBox generation={generation} />
        </>
      )}
      {state.data && (
        <>
          <div className="sev-cards" role="group" aria-label="Filter by severity">
            {SEVERITIES.map((s) => (
              <button
                key={s}
                type="button"
                className={`sev-card sev-${s} ${severities.has(s) ? "on" : ""}`}
                aria-pressed={severities.has(s)}
                onClick={() => toggleSeverity(s)}
              >
                <span className="sev-card-count">{state.data!.summary[s]}</span>
                <span className="sev-card-label">{SEVERITY_LABEL[s]}</span>
              </button>
            ))}
          </div>

          <div className="filter-bar">
            <input type="search" placeholder="Search title, description, MITRE id…" aria-label="Search findings" value={search} onChange={(e) => setSearch(e.target.value)} />
            <EnvironmentSelect value={env} onChange={setEnv} list={envs} />
            <select aria-label="Category" value={category} onChange={(e) => setCategory(e.target.value)}>
              <option value="">All categories</option>
              {KIND_CATEGORIES.map((c) => (
                <option key={c} value={c}>
                  {c}
                </option>
              ))}
            </select>
            <select aria-label="Status" value={status} onChange={(e) => setStatus(e.target.value as "open" | "accepted" | "all")}>
              <option value="open">Open</option>
              <option value="accepted">Accepted risks{state.data.accepted_count ? ` (${state.data.accepted_count})` : ""}</option>
              <option value="all">Open and accepted</option>
            </select>
            <select aria-label="Finding kind" value={kind} onChange={(e) => setKind(e.target.value)}>
              <option value="">Edges and nodes</option>
              <option value="edges">Edge findings</option>
              <option value="nodes">Node findings</option>
            </select>
            <div className="seg" role="radiogroup" aria-label="Order">
              <button type="button" role="radio" aria-checked={sort.key === "severity"} className={sort.key === "severity" ? "on" : ""} onClick={() => setSort({ key: "severity", desc: false })}>
                By severity
              </button>
              <button
                type="button"
                role="radio"
                aria-checked={sort.key === "exposure"}
                className={sort.key === "exposure" ? "on" : ""}
                onClick={() => setSort({ key: "exposure", desc: true })}
                title="Findings whose fix cuts the most principals off Tier Zero first"
              >
                By paths cut
              </button>
            </div>
            <span className="muted small-text" title={`Snapshot ${state.data.snapshot_id}, computed in ${Math.round(state.data.computed_ms)} ms`}>
              {rows.length} of {state.data.findings.length} findings
            </span>
          </div>
          <NotCheckedNote generation={generation} />
          {status === "accepted" && (
            <AcceptedRegister
              refresh={`${generation}|${state.data.accepted_count ?? 0}|${state.data.findings.reduce((n, x) => n + (x.accepted_items ?? 0), 0)}`}
              onChange={state.reload}
            />
          )}

          {state.data.findings.length === 0 ? (
            unchecked.length > 0 ? (
              <EmptyState title="No findings among the checks that ran">
                {unchecked.length} finding{unchecked.length === 1 ? "" : "s"} could not be checked (listed above), so this is not a clean result.
              </EmptyState>
            ) : (
              <EmptyState title="No findings">Nothing in this graph matched a detection.</EmptyState>
            )
          ) : rows.length === 0 ? (
            <EmptyState title="No finding matches the filters" />
          ) : (
            <div className="table-card">
              <table className="data-table findings-table">
                <thead>
                  <tr>
                    {th("severity", "Severity")}
                    {th("title", "Finding")}
                    {th("category", "Category", "wide-only")}
                    {th("count", "Count", "num")}
                    {th("exposure", "Exposure impact", "", GLOSSARY.exposureImpact)}
                  </tr>
                </thead>
                <tbody>
                  {rows.map((f) => (
                    <tr key={f.id}>
                      <td>
                        <SeverityBadge severity={f.severity} />
                      </td>
                      <td>
                        <a className="finding-link" href={routeHref("findings", f.id)}>
                          {f.title}
                        </a>
                        {f.accepted && (
                          <span className="tag off small-tag" title={`Accepted by ${f.accepted.accepted_by}: ${f.accepted.reason}`}>
                            accepted risk
                          </span>
                        )}
                        {!f.accepted && (f.accepted_items ?? 0) > 0 && (
                          <span className="tag off small-tag" title="Items accepted one by one; the rest are still open">
                            {f.accepted_items} item{f.accepted_items === 1 ? "" : "s"} accepted
                          </span>
                        )}
                        <div>
                          <MitreChips ids={f.mitre} />
                        </div>
                      </td>
                      <td className="nowrap wide-only">
                        {f.category} <span className="muted small-text">· {f.kind}</span>
                      </td>
                      <td className="num">{f.count.toLocaleString()}</td>
                      <td className="impact-cell">
                        {f.exposure ? (
                          <ImpactBar
                            cut={f.exposure.principals_cut}
                            percent={f.exposure.percent_of_exposed}
                            target={f.exposure.target}
                            through={f.exposure.principals_through}
                          />
                        ) : (
                          <span className="muted small-text" title="Not measured as paths cut: this finding lists accounts or computers with a risky setting. Open it for what it allows.">
                            not measured
                          </span>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </>
      )}
    </div>
  );
}
