import { api } from "../../api/client";
import type { TiersReport } from "../../api/types";
import { useAnalysis } from "../../hooks/useAnalysis";
import { routeHref } from "../../hooks/useRoute";
import { useCatalog } from "../../state/CatalogContext";

const fmt = new Intl.NumberFormat();

function Stat({ value, label, href }: { value: number; label: string; href?: string }) {
  return (
    <div className="stat">
      <span className={`stat-value ${href && value > 0 ? "warn-text" : ""}`}>{fmt.format(value)}</span>
      <span className="stat-label">{href && value > 0 ? <a href={href}>{label}</a> : label}</span>
    </div>
  );
}

/** Computers and admin accounts per tier (GET /tiers). Hidden until computers have tiers. */
export function TiersCard() {
  const { generation } = useCatalog();
  const state = useAnalysis<TiersReport>(api.tiers, `tiers|${generation}`);
  const r = state.data;
  if (!r || !r.tiered) return null;
  const c = r.computers;
  const a = r.accounts;
  return (
    <section className="card">
      <div className="section-head">
        <h2>Tiers</h2>
        <span className="muted small-text">Tier 1 (servers) and Tier 2 (workstations) by operating system; admins by where they hold local admin</span>
      </div>
      <h3 className="small-heading">Computers</h3>
      <div className="stat-grid">
        <Stat value={c.tier0} label="Tier Zero" />
        <Stat value={c.tier1} label="Tier 1 (servers)" />
        <Stat value={c.tier2} label="Tier 2 (workstations)" />
        <Stat value={c.untiered} label="no operating system" />
      </div>
      <h3 className="small-heading">Admin accounts</h3>
      <div className="stat-grid">
        <Stat value={a.tier0} label="Tier Zero" />
        <Stat value={a.tier1} label="Tier 1 (servers) only" />
        <Stat value={a.tier2} label="Tier 2 (workstations) only" />
        <Stat value={a.tier1_and_tier2} label="both tiers" href={routeHref("findings", "tier-cross-admin")} />
      </div>
      <p className="muted small-text">
        Tiering findings: <a href={routeHref("findings", "tier2-controls-tier1")}>Tier 2 (workstations) control of Tier 1 (servers)</a> ·{" "}
        <a href={routeHref("findings", "tier1-logon-tier2")}>Tier 1 (servers) admins on Tier 2 (workstations)</a> ·{" "}
        <a href={routeHref("findings", "privileged-sessions")}>privileged sessions below Tier Zero</a>
      </p>
    </section>
  );
}
