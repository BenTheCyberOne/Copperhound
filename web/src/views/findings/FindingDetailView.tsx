import { useEffect, useState } from "react";
import { api, errorMessage } from "../../api/client";
import type { FindingDetail, FindingItem, GraphResult } from "../../api/types";
import { EdgeHelpList, EdgeKindLabel } from "../../components/EdgeHelp";
import { HandOffDialog, type HandOffEdge } from "../../components/HandOffDialog";
import { Term } from "../../components/Term";
import { KindBadge } from "../../components/KindBadge";
import { Pager } from "../../components/Pager";
import { EmptyState, StatusView } from "../../components/StatusView";
import { useAnalysis } from "../../hooks/useAnalysis";
import { navigate, routeHref } from "../../hooks/useRoute";
import { useApp } from "../../state/AppContext";
import { useCatalog } from "../../state/CatalogContext";
import { useFixList, type FixEdge } from "../../state/FixListContext";
import { downloadCsv } from "../../util/csv";
import { day } from "../../util/format";
import { ImpactBar, MitreChips, RichText, SeverityBadge } from "./findingParts";
import { FindingTrend } from "./FindingTrend";
import { AcceptItemsDialog, RiskAcceptanceCard } from "./RiskAcceptanceCard";
import { useSession } from "../../state/SessionContext";
import { useEnvironment } from "../../hooks/useEnvironment";

const PAGE = 100;
const EXPORT_MAX = 20000;

const isEdge = (i: FindingItem): i is FixEdge => "src" in i;

/** Fetches every item page (bounded), e.g. for CSV export or "simulate fixing all". */
async function allItems(id: string, total: number, env?: string): Promise<FindingItem[]> {
  const out: FindingItem[] = [];
  for (let offset = 0; offset < Math.min(total, EXPORT_MAX); offset += 1000) {
    out.push(...(await api.finding(id, offset, 1000, env)).items);
  }
  return out;
}

function itemGraph(items: FindingItem[]): GraphResult {
  const nodes = new Map(items.flatMap((i) => (isEdge(i) ? [i.src, i.dst] : [i.node])).map((n) => [n.id, n]));
  const edges = items.filter(isEdge).map((i) => ({ src: i.src.id, dst: i.dst.id, kind: i.kind }));
  return { nodes: [...nodes.values()], edges, truncated: false, elapsed_ms: 0 };
}

export function FindingDetailView({ id }: { id: string }) {
  const { generation, edgeKinds } = useCatalog();
  const { loadResult, openInEditor, notify, track } = useApp();
  const fixList = useFixList();
  const [offset, setOffset] = useState(0);
  /** Edges whose fix commands are shown (one item's "Fix command"). */
  const [handOff, setHandOff] = useState<HandOffEdge[] | null>(null);
  /** Item keys ticked for "Accept selected". */
  const [picked, setPicked] = useState<Set<string>>(new Set());
  /** Items whose acceptance form is open. */
  const [accepting, setAccepting] = useState<FindingItem[] | null>(null);
  const { lock } = useSession();
  const [env, , envs] = useEnvironment(generation);
  const envName = envs.find((e) => e.id === env)?.name;
  const state = useAnalysis(() => api.finding(id, offset, PAGE, env), `${id}|${offset}|${generation}|${env}`);
  // Another graph or environment lists other items (another finding remounts this view).
  useEffect(() => {
    setOffset(0);
    setPicked(new Set());
  }, [generation, env]);
  const f: FindingDetail | null = state.data && state.data.id === id ? state.data : null;

  const showOnCanvas = (g: GraphResult) => {
    loadResult(g, { forceMerge: false });
    navigate("explore");
  };

  const addToFixList = (edges: FixEdge[], skipped = "") => {
    const n = fixList.addEdges(edges);
    notify((n > 0 ? `Added ${n} edge${n === 1 ? "" : "s"} to the fix list (Remediation).` : "Those edges are already in the fix list.") + skipped);
  };

  const itemLabel = (i: FindingItem) => (isEdge(i) ? `${i.src.name} → ${i.kind} → ${i.dst.name}` : i.node.name);
  const togglePick = (key: string) =>
    setPicked((cur) => {
      const next = new Set(cur);
      if (next.has(key)) next.delete(key);
      else next.add(key);
      return next;
    });
  const revokeItem = async (key: string) => {
    if (!f) return;
    try {
      await track(api.revokeAcceptance(f.id, key));
      notify("Item acceptance revoked; the item is open again.");
      state.reload();
    } catch (e) {
      notify(errorMessage(e), "error");
    }
  };

  const exportCsv = async () => {
    if (!f) return;
    try {
      const items = await track(allItems(f.id, f.total, env));
      if (f.kind === "edges") {
        downloadCsv(
          `${f.id}.csv`,
          ["source", "source_kind", "source_objectid", "edge", "target", "target_kind", "target_objectid"],
          items.filter(isEdge).map((i) => [i.src.name, i.src.kind, i.src.objectid, i.kind, i.dst.name, i.dst.kind, i.dst.objectid]),
        );
      } else {
        downloadCsv(
          `${f.id}.csv`,
          ["name", "kind", "objectid", "enabled", "tier0"],
          items.flatMap((i) => ("node" in i ? [[i.node.name, i.node.kind, i.node.objectid, i.node.enabled, i.node.tier0]] : [])),
        );
      }
      if (f.total > EXPORT_MAX) notify(`Exported the first ${EXPORT_MAX.toLocaleString()} of ${f.total.toLocaleString()} items.`, "warn");
    } catch (e) {
      notify(errorMessage(e), "error");
    }
  };

  const simulateAll = async () => {
    if (!f) return;
    try {
      const items = await track(allItems(f.id, f.total, env));
      // Accepted risks and directory sync accounts' rights are added one by one, on purpose.
      const accepted = items.filter((i) => i.accepted).length;
      const sync = items.filter((i) => !i.accepted && i.caution === "sync_account").length;
      const take = items.filter((i) => !i.accepted && i.caution !== "sync_account");
      const skipped = [accepted > 0 && `${accepted} accepted`, sync > 0 && `${sync} sync account${sync === 1 ? "" : "s"}`].filter(Boolean).join(" and ");
      addToFixList(
        take.flatMap((i) => (isEdge(i) ? [i] : (i.fix_edges ?? []))),
        skipped ? ` Skipped ${skipped}: add ${accepted + sync === 1 ? "it" : "them"} one by one if you mean to.` : "",
      );
    } catch (e) {
      notify(errorMessage(e), "error");
    }
  };

  const itemKeys = !!f && f.items.some((i) => i.key);
  const openKeys = f ? f.items.flatMap((i) => (i.key && !i.accepted ? [i.key] : [])) : [];
  const acceptedHere = f ? f.items.filter((i) => i.accepted).length : 0;

  return (
    <div className="view-page">
      <nav className="breadcrumbs" aria-label="Breadcrumb">
        <a href={routeHref("findings")}>Findings</a> <span aria-hidden="true">/</span> <span>{f?.title ?? id}</span>
      </nav>
      {state.error && !state.data && /^no finding/i.test(state.error) ? (
        // A stale link or a finding this snapshot doesn't have: retrying won't help.
        <EmptyState title="Finding not found" icon="missing">
          “{id}” is not among the findings of the current data (it may have been fixed, or the link is old).{" "}
          <a href={routeHref("findings")}>All findings</a>
        </EmptyState>
      ) : state.error && !state.data && /could not be evaluated/i.test(state.error) ? (
        <>
          <EmptyState
            title="This finding could not be checked"
            icon="missing"
            action={
              <button type="button" onClick={state.reload}>
                Retry
              </button>
            }
          >
            It is unknown, not fixed; Posture and alerts use its last known result. It is checked again when the graph is rebuilt. Reason:{" "}
            {state.error.replace(/^.*?could not be evaluated: /, "")}
          </EmptyState>
          <FindingTrend id={id} generation={generation} />
        </>
      ) : (
        <StatusView state={state} what="this finding" />
      )}
      {f && (
        <>
          <header className="view-head">
            <div>
              <div className="row gap wrap">
                <SeverityBadge severity={f.severity} />
                {f.accepted && <span className="tag off">accepted risk</span>}
                <span className="muted small-text">
                  {f.category} · {f.kind === "edges" ? "edge finding" : "node finding"} · <code>{f.id}</code>
                  {envName && <> · only {envName}</>}
                </span>
              </div>
              <h1>{f.title}</h1>
              <MitreChips ids={f.mitre} />
            </div>
            <div className="head-actions">
              <button type="button" className="primary" onClick={() => showOnCanvas(f.graph)}>
                Show on canvas
              </button>
              {(f.kind === "edges" || f.items.some((i) => !isEdge(i) && i.fix_edges?.length)) && (
                <button type="button" onClick={() => void simulateAll()} title="Add every affected relationship to the fix list (Remediation) to simulate removing them. Accepted items and directory sync accounts are left out.">
                  Add all to fix list
                </button>
              )}
              <button type="button" onClick={() => void exportCsv()}>
                Export CSV
              </button>
            </div>
          </header>

          <div className="stat-grid wide">
            <div className="stat">
              <span className="stat-value">{f.total.toLocaleString()}</span>
              <span className="stat-label">{f.kind === "edges" ? "affected edges" : "affected objects"}</span>
            </div>
            {f.exposure && (
              <div className="stat stat-wide">
                <span className="stat-value">{f.exposure.principals_cut.toLocaleString()}</span>
                <span className="stat-label">
                  <Term k="principals">principals</Term> would lose every path to {f.exposure.target} if fixed
                  {f.exposure.principals_cut === 0 && " (other paths remain: fix several findings together)"}
                  {f.exposure.principals_through !== undefined && (
                    <> · {f.exposure.principals_through.toLocaleString()} have a path through it</>
                  )}
                </span>
                {f.exposure.principals_cut > 0 && (
                  <ImpactBar cut={f.exposure.principals_cut} percent={f.exposure.percent_of_exposed} target={f.exposure.target} />
                )}
              </div>
            )}
          </div>

          <section className="card finding-explain">
            <h2>What it is</h2>
            <RichText text={f.description} />
            <h2>Why it matters</h2>
            <RichText text={f.impact} />
            <h2>How to fix it</h2>
            <RichText text={f.remediation} />
          </section>

          <section className="card">
            <div className="section-head">
              <h2>
                Affected {f.kind === "edges" ? "relationships" : "objects"} <span className="muted num">{f.total.toLocaleString()}</span>
                {acceptedHere > 0 && <span className="tag off small-tag">{acceptedHere} accepted on this page</span>}
              </h2>
              <div className="head-actions">
                {itemKeys && (
                  <button
                    type="button"
                    className="small"
                    {...lock("analyst", "Accept the ticked items as a risk")}
                    disabled={picked.size === 0}
                    onClick={() => setAccepting(f.items.filter((i) => i.key && picked.has(i.key)))}
                  >
                    Accept selected{picked.size > 0 ? ` (${picked.size})` : ""}…
                  </button>
                )}
                <Pager
                  offset={offset}
                  total={f.total}
                  page={PAGE}
                  onChange={(o) => {
                    setPicked(new Set());
                    setOffset(o);
                  }}
                />
              </div>
            </div>
            {f.items.length === 0 ? (
              <EmptyState title="No items on this page" />
            ) : (
              <div className="x-scroll">
                <table className="data-table finding-items">
                  <thead>
                    <tr>
                      {itemKeys && (
                        <th className="pick-col">
                          <input
                            type="checkbox"
                            aria-label="Select every open item on this page"
                            checked={openKeys.length > 0 && openKeys.every((k) => picked.has(k))}
                            onChange={(e) => setPicked(e.target.checked ? new Set(openKeys) : new Set())}
                          />
                        </th>
                      )}
                      {f.kind === "edges" ? (
                        <>
                          <th>Source</th>
                          <th>Edge</th>
                          <th>Target</th>
                        </>
                      ) : (
                        <>
                          <th>Object</th>
                          <th>Kind</th>
                        </>
                      )}
                      <th>
                        <span className="sr-only">Actions</span>
                      </th>
                    </tr>
                  </thead>
                  <tbody>
                    {f.items.map((i, k) => (
                      <tr key={i.key ?? (isEdge(i) ? `${i.src.id}|${i.kind}|${i.dst.id}` : `${i.node.id}-${k}`)} className={i.accepted ? "accepted-row" : ""}>
                        {itemKeys && (
                          <td className="pick-col">
                            {i.key && !i.accepted && (
                              <input type="checkbox" aria-label={`Select ${itemLabel(i)}`} checked={picked.has(i.key)} onChange={() => togglePick(i.key!)} />
                            )}
                          </td>
                        )}
                        {isEdge(i) ? (
                          <>
                            <td>
                              <KindBadge kind={i.src.kind} dotOnly /> {i.src.name}
                            </td>
                            <td className="edge-kind">
                              <EdgeKindLabel kind={i.kind} />
                            </td>
                            <td>
                              <KindBadge kind={i.dst.kind} dotOnly /> {i.dst.name}
                            </td>
                          </>
                        ) : (
                          <>
                            <td>{i.node.name}</td>
                            <td>
                              <KindBadge kind={i.node.kind} />
                            </td>
                          </>
                        )}
                        <td className="row-actions">
                          {i.accepted && (
                            <span
                              className="tag off small-tag"
                              title={`Accepted by ${i.accepted.accepted_by} on ${day(i.accepted.accepted_at)}${i.accepted.expires_at ? `, until ${day(i.accepted.expires_at)}` : ""}: ${i.accepted.reason}`}
                            >
                              accepted
                            </span>
                          )}
                          <button type="button" className="small" onClick={() => showOnCanvas(itemGraph([i]))}>
                            Show
                          </button>
                          {isEdge(i) ? (
                            <>
                              <button type="button" className="small" onClick={() => setHandOff([i])} title="The command that removes this relationship, to copy or send as a ticket">
                                Fix command
                              </button>
                              <button type="button" className="small" onClick={() => addToFixList([i])} title="Add to the fix list (Remediation) to simulate removing it">
                                Add to fix list
                              </button>
                            </>
                          ) : (
                            <>
                              {!!i.fix?.length && (
                                <button type="button" className="small" onClick={() => setHandOff(i.fix!)} title="The command that fixes this account, to copy or send as a ticket">
                                  Fix command
                                </button>
                              )}
                              {!!i.fix_edges?.length && (
                                <button type="button" className="small" onClick={() => addToFixList(i.fix_edges!)} title="Add its edges to the fix list (Remediation) to simulate removing them">
                                  Add to fix list
                                </button>
                              )}
                            </>
                          )}
                          {i.key &&
                            (i.accepted ? (
                              <button type="button" className="small" onClick={() => void revokeItem(i.key!)} {...lock("analyst")}>
                                Revoke
                              </button>
                            ) : (
                              <button
                                type="button"
                                className="small"
                                onClick={() => setAccepting([i])}
                                {...lock("analyst", "Accept only this item as a risk")}
                              >
                                Accept…
                              </button>
                            ))}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>

          <FindingTrend id={f.id} generation={generation} />

          {f.kind === "edges" && f.items.some((i) => isEdge(i) && edgeKinds.some((e) => e.name === i.kind && e.help)) && (
            <section className="card">
              <EdgeHelpList title="About these edges" kinds={f.items.filter(isEdge).map((i) => i.kind)} />
            </section>
          )}

          <details className="card disclosure">
            <summary>
              <h2>Detection query (CHQL)</h2>
            </summary>
            <p className="muted small-text">The CopperHound query that finds these items. Open it in the editor to adapt it.</p>
            <pre className="code-block">{f.query}</pre>
            <button
              type="button"
              className="small"
              onClick={() => {
                openInEditor(f.query);
                navigate("explore");
              }}
            >
              Open in editor
            </button>
          </details>

          <RiskAcceptanceCard id={f.id} accepted={f.accepted} onChange={state.reload} />
          {accepting && accepting.length > 0 && (
            <AcceptItemsDialog
              id={f.id}
              items={accepting.map((i) => i.key!)}
              labels={accepting.map(itemLabel)}
              onClose={() => setAccepting(null)}
              onDone={() => {
                setPicked(new Set());
                state.reload();
              }}
            />
          )}
          {handOff && <HandOffDialog edges={handOff} title={`Fix: ${f.title}`} onClose={() => setHandOff(null)} />}
        </>
      )}
    </div>
  );
}
