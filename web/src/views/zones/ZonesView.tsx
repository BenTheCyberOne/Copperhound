import { useMemo, useState } from "react";
import { api, errorMessage } from "../../api/client";
import type { Node, Zone } from "../../api/types";
import { useConfirm } from "../../components/ConfirmDialog";
import { ExposureReport } from "../../components/ExposureReport";
import { KindBadge } from "../../components/KindBadge";
import { NumberField } from "../../components/NumberField";
import { Pager } from "../../components/Pager";
import { EmptyState, NotFound, StatusView } from "../../components/StatusView";
import { useChokeActions } from "../../components/useChokeActions";
import { useAnalysis } from "../../hooks/useAnalysis";
import { navigate, routeHref } from "../../hooks/useRoute";
import { useSettings } from "../../settings/SettingsContext";
import { useApp } from "../../state/AppContext";
import { useCatalog } from "../../state/CatalogContext";
import { ReadOnlyNote, useSession } from "../../state/SessionContext";
import { MEMBER_FETCH_LIMIT, useZones } from "../../state/ZonesContext";
import { ZoneDialog } from "./ZoneDialog";
import { ZoneReviewPanel } from "./ZoneReviewPanel";

/** Kinds that can be enabled or disabled; others carry no such state. */
const ACCOUNT_KINDS = new Set(["User", "Computer", "AZUser", "AZServicePrincipal", "AZDevice"]);

const PAGE = 200;
/** Zones up to this size load whole, so sorting and the Source filter cover every member. */
const LOAD_ALL = 5000;

type Member = Node & { tier0_reason?: string | null; tier0_derived?: boolean };
type Source = "builtin" | "marked" | "derived";
const SOURCE_LABEL: Record<Source, string> = { builtin: "Built-in rule", marked: "Marked by operator", derived: "Derived" };
const SOURCE_ORDER: Record<Source, number> = { builtin: 0, marked: 1, derived: 2 };
/** The server's wording for an operator's mark (GET /zones/tier0/members). */
const MARKED_REASON = "Marked Tier Zero by an operator.";
const sourceOf = (n: Member): Source => (n.tier0_reason === MARKED_REASON ? "marked" : n.tier0_derived ? "derived" : "builtin");
type SortKey = "source" | "name" | "kind";

export function ZonesView({ zoneId }: { zoneId: string | null }) {
  const { zones, error, loaded, reload } = useZones();
  const { lock } = useSession();
  const [dialog, setDialog] = useState<{ editing: Zone | null } | null>(null);
  const selected = zones.find((z) => z.id === zoneId) ?? (zoneId ? null : (zones[0] ?? null));

  if (loaded && zoneId && !selected) {
    return (
      <NotFound title={`No zone "${zoneId}"`} backHref={routeHref("zones")} backLabel="Go to Tier Zero & zones">
        It may have been deleted or renamed.
      </NotFound>
    );
  }

  return (
    <div className="view-page">
      <header className="view-head">
        <div>
          <h1>Tier Zero &amp; zones</h1>
          <p className="muted">
            Tier Zero is what an attacker must not reach. Other privilege zones are further sets of targets you protect; exposure,
            simulation and planning work against any of them.
          </p>
        </div>
        <button type="button" className="primary" onClick={() => setDialog({ editing: null })} {...lock("analyst")}>
          New zone
        </button>
      </header>
      {error && <p className="error">{error}</p>}
      <ReadOnlyNote need="analyst" what="creating, editing and deleting zones" />
      {!loaded && <p className="muted">Loading zones…</p>}
      {loaded && (
        <div className="zones-layout">
          <ul className="zone-list" aria-label="Zones">
            {zones.map((z) => (
              <li key={z.id}>
                <a href={routeHref("zones", z.id)} className={`zone-item ${selected?.id === z.id ? "active" : ""}`} aria-current={selected?.id === z.id ? "page" : undefined}>
                  <span className="zone-swatch" style={{ background: z.color }} />
                  <span className="zone-name">{z.name}</span>
                  {z.builtin && <span className="tag">built-in</span>}
                  {z.weight !== 1 && (
                    <span className="tag" title="Weight in cross-zone remediation plans">
                      ×{z.weight}
                    </span>
                  )}
                  <span className="muted num small-text">{z.member_count.toLocaleString()}</span>
                </a>
              </li>
            ))}
          </ul>
          {selected ? <ZoneDetail key={selected.id} zone={selected} onEdit={() => setDialog({ editing: selected })} /> : <EmptyState title="No zones" />}
        </div>
      )}
      {dialog && (
        <ZoneDialog
          editing={dialog.editing}
          onClose={() => setDialog(null)}
          onSaved={(z) => {
            setDialog(null);
            reload();
            navigate("zones", z.id);
          }}
        />
      )}
    </div>
  );
}

function ZoneDetail({ zone, onEdit }: { zone: Zone; onEdit: () => void }) {
  const { generation } = useCatalog();
  const { reload } = useZones();
  const { loadResult, openInEditor, notify, track, select, store } = useApp();
  const { settings, update } = useSettings();
  const { lock, gate } = useSession();
  const [confirm, confirmDialog] = useConfirm();
  const [tab, setTab] = useState<"exposure" | "members" | "review">("exposure");
  const [offset, setOffset] = useState(0);
  const [sort, setSort] = useState<SortKey>("source");
  const [source, setSource] = useState<Source | "">("");
  // Small zones load whole (sort and filter see every member); big ones page on the server.
  const whole = zone.member_count <= LOAD_ALL;
  const members = useAnalysis(
    () => api.zoneMembers(zone.id, whole ? 0 : offset, whole ? LOAD_ALL : PAGE),
    `${zone.id}|${whole ? "all" : offset}|${generation}|${zone.member_count}`,
    tab === "members",
  );
  const isTier0 = zone.id === "tier0";
  const rows = useMemo(() => {
    const items = (members.data?.items ?? []) as Member[];
    const kept = isTier0 && source ? items.filter((n) => sourceOf(n) === source) : items;
    const byName = (a: Member, b: Member) => a.name.localeCompare(b.name, undefined, { numeric: true });
    return [...kept].sort((a, b) =>
      sort === "name"
        ? byName(a, b)
        : sort === "kind"
          ? a.kind.localeCompare(b.kind) || byName(a, b)
          : (isTier0 ? SOURCE_ORDER[sourceOf(a)] - SOURCE_ORDER[sourceOf(b)] : 0) || a.kind.localeCompare(b.kind) || byName(a, b),
    );
  }, [members.data, isTier0, source, sort]);
  const shownRows = whole ? rows.slice(offset, offset + PAGE) : rows;
  const total = whole ? rows.length : (members.data?.total ?? 0);
  const counts = useMemo(() => {
    const c: Record<Source, number> = { builtin: 0, marked: 0, derived: 0 };
    for (const n of (members.data?.items ?? []) as Member[]) c[sourceOf(n)]++;
    return c;
  }, [members.data]);

  /** Open the object's details, as Identities does: on the Explore canvas, selected. */
  const show = (n: Node) => {
    navigate("explore");
    if (store.has(n.id)) select(n.id);
    else loadResult({ nodes: [n], edges: [], truncated: false, elapsed_ms: 0 }, { forceMerge: true, select: n.id });
  };
  const exposure = useAnalysis(
    () => (zone.id === "tier0" ? api.tier0(25) : api.zoneExposure(zone.id, 25)),
    `${zone.id}|${generation}|${zone.member_count}`,
    tab === "exposure",
  );
  const { shown, showChoke, addChoke } = useChokeActions(zone.id);
  const ringOn = !settings.hiddenZoneRings.includes(zone.id);

  const byHand = new Set(zone.objects);
  const removeObject = async (oid: string, name: string) => {
    try {
      const r = await track(api.zoneObjects(zone.id, { remove: [oid] }));
      notify(
        r.still_matched.length > 0
          ? `${name} is no longer added by hand, but the selector still matches it. Revoke it in Review to keep it out.`
          : `Removed ${name} from “${zone.name}”.`,
        r.still_matched.length > 0 ? "warn" : undefined,
      );
      reload();
    } catch (e) {
      notify(errorMessage(e), "error");
    }
  };

  const setWeight = async (w: number) => {
    try {
      await track(api.setZoneWeight(zone.id, w));
      reload();
    } catch (e) {
      notify(errorMessage(e), "error");
    }
  };

  const remove = async () => {
    const ok = await confirm({
      title: `Delete zone “${zone.name}”?`,
      body: "The zone, its weight and its review decisions are removed. The objects themselves are not changed.",
      confirmLabel: "Delete zone",
      danger: true,
    });
    if (!ok) return;
    try {
      await track(api.deleteZone(zone.id));
      reload();
      navigate("zones");
    } catch (e) {
      notify(errorMessage(e), "error");
    }
  };

  return (
    <section className="card zone-detail" aria-labelledby="zone-title">
      <div className="section-head">
        <h2 id="zone-title" className="row gap">
          <span className="zone-swatch big" style={{ background: zone.color }} /> {zone.name}
        </h2>
        <div className="head-actions">
          <label className="toggle" title={zone.member_count > MEMBER_FETCH_LIMIT ? `Rings are drawn only for zones up to ${MEMBER_FETCH_LIMIT.toLocaleString()} members` : undefined}>
            <input
              type="checkbox"
              checked={ringOn}
              disabled={zone.member_count > MEMBER_FETCH_LIMIT}
              onChange={() =>
                update({
                  hiddenZoneRings: ringOn ? [...settings.hiddenZoneRings, zone.id] : settings.hiddenZoneRings.filter((z) => z !== zone.id),
                })
              }
            />
            Ring on canvas
          </label>
          <label className="row gap zone-weight" title="How much this zone counts in cross-zone remediation plans (0 leaves it out)">
            Plan weight
            <NumberField
              value={zone.weight}
              min={0}
              max={100}
              aria-label="Plan weight"
              onCommit={(v) => void setWeight(Math.round(v))}
              {...gate("analyst")}
            />
          </label>
          {!zone.builtin && (
            <>
              <button type="button" className="small" onClick={onEdit} {...lock("analyst")}>
                Edit
              </button>
              <button type="button" className="small danger" onClick={() => void remove()} {...lock("analyst")}>
                Delete
              </button>
            </>
          )}
        </div>
      </div>
      {zone.description && <p>{zone.description}</p>}
      {zone.selector.trim() ? (
        <div className="selector-row">
          <pre className="code-block">{zone.selector}</pre>
          <button
            type="button"
            className="small"
            onClick={() => {
              openInEditor(zone.selector);
              navigate("explore");
            }}
          >
            Open in editor
          </button>
        </div>
      ) : (
        <p className="muted small-text">No selector: the members are added by hand (right-click an object → Add to zone…).</p>
      )}
      {zone.selector.trim() && zone.objects.length > 0 && (
        <p className="muted small-text">
          Plus {zone.objects.length.toLocaleString()} object{zone.objects.length === 1 ? "" : "s"} added by hand.
        </p>
      )}

      <div className="tabs inline-tabs" role="tablist">
        {(zone.builtin ? (["exposure", "members"] as const) : (["exposure", "members", "review"] as const)).map((t) => (
          <button key={t} type="button" role="tab" aria-selected={tab === t} className={tab === t ? "active" : ""} onClick={() => setTab(t)}>
            {t === "exposure" ? "Exposure & choke points" : t === "members" ? `Members (${zone.member_count.toLocaleString()})` : "Review"}
          </button>
        ))}
      </div>

      {tab === "exposure" && (
        <div role="tabpanel">
          <StatusView state={exposure} what={`${zone.name} exposure`} />
          {exposure.data && (
            <ExposureReport
              report={exposure.data}
              zoneName={zone.name}
              activeKey={shown?.key ?? null}
              onShowChoke={(cp) => void showChoke(cp).then((ok) => ok && navigate("explore"))}
              onAddToFixList={addChoke}
            />
          )}
        </div>
      )}
      {tab === "review" && <ZoneReviewPanel zone={zone} />}
      {tab === "members" && (
        <div role="tabpanel">
          <StatusView state={members} what="members" />
          {members.data && (
            <>
              <div className="section-head">
                <button
                  type="button"
                  className="small"
                  disabled={shownRows.length === 0}
                  onClick={() => {
                    loadResult({ nodes: shownRows, edges: [], truncated: false, elapsed_ms: 0 });
                    navigate("explore");
                  }}
                >
                  Show this page on canvas
                </button>
                <Pager offset={offset} total={total} page={PAGE} onChange={setOffset} />
              </div>
              <div className="row gap wrap member-tools">
                <label className="row gap">
                  Sort by
                  <select value={sort} onChange={(e) => setSort(e.target.value as SortKey)} disabled={!whole} title={whole ? undefined : "Too many members to sort here"}>
                    <option value="source">{isTier0 ? "Source, then kind" : "Kind"}</option>
                    <option value="name">Name</option>
                    <option value="kind">Kind, then name</option>
                  </select>
                </label>
                {isTier0 && (
                  <label className="row gap">
                    Source
                    <select
                      value={source}
                      onChange={(e) => {
                        setSource(e.target.value as Source | "");
                        setOffset(0);
                      }}
                      disabled={!whole}
                    >
                      <option value="">All ({(members.data.items.length).toLocaleString()})</option>
                      {(Object.keys(SOURCE_LABEL) as Source[]).map((k) => (
                        <option key={k} value={k}>
                          {SOURCE_LABEL[k]} ({counts[k].toLocaleString()})
                        </option>
                      ))}
                    </select>
                  </label>
                )}
                {!whole && <span className="muted small-text">Sorted as the server returns them: this zone has more than {LOAD_ALL.toLocaleString()} members.</span>}
              </div>
              {isTier0 && <p className="muted small-text">Add objects with right-click → Mark Tier Zero on the canvas.</p>}
              {members.data.items.length === 0 ? (
                <EmptyState title="This zone has no members">Check the selector — it must return nodes.</EmptyState>
              ) : shownRows.length === 0 ? (
                <EmptyState title="No member matches the filter" />
              ) : (
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Name</th>
                      <th>Kind</th>
                      <th>Status</th>
                      {isTier0 && <th>Source</th>}
                      {isTier0 && <th>Why Tier Zero</th>}
                      {byHand.size > 0 && <th aria-label="Actions" />}
                    </tr>
                  </thead>
                  <tbody>
                    {shownRows.map((n) => (
                      <tr key={n.id}>
                        <td>
                          <button type="button" className="entity-link" onClick={() => show(n)} title="Show on the canvas with its details">
                            {n.name}
                          </button>
                        </td>
                        <td>
                          <KindBadge kind={n.kind} />
                        </td>
                        <td>
                          <span className="tags">
                          {!n.enabled && ACCOUNT_KINDS.has(n.kind) && <span className="tag off">disabled</span>}
                          {n.tier0 && <span className="tag tier0">Tier Zero</span>}
                          {n.owned && <span className="tag owned">owned</span>}
                          {byHand.has(n.objectid.toUpperCase()) && <span className="tag">added by hand</span>}
                          </span>
                        </td>
                        {isTier0 && <td className="small-text nowrap">{SOURCE_LABEL[sourceOf(n)]}</td>}
                        {isTier0 && <td className="small-text">{n.tier0_reason ?? <span className="muted">—</span>}</td>}
                        {byHand.size > 0 && (
                          <td>
                            {byHand.has(n.objectid.toUpperCase()) && (
                              <button type="button" className="small" onClick={() => void removeObject(n.objectid, n.name)} {...lock("analyst")}>
                                Remove
                              </button>
                            )}
                          </td>
                        )}
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}
            </>
          )}
        </div>
      )}
      {confirmDialog}
    </section>
  );
}
