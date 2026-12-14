import { api } from "../api/client";
import { CheapestToTier0 } from "../components/CheapestToTier0";
import { StatusView } from "../components/StatusView";
import { Term } from "../components/Term";
import { kindShort } from "../graph/kinds";
import { useAnalysis } from "../hooks/useAnalysis";
import { routeHref } from "../hooks/useRoute";
import { useApp } from "../state/AppContext";
import { useCatalog } from "../state/CatalogContext";

const fmt = new Intl.NumberFormat();

/**
 * Explore → To Tier Zero: the headline numbers and the cheapest routes to Tier Zero.
 * The full exposure report and its choke points live in Zones → Tier Zero.
 */
export function Tier0Tab({ active }: { active: boolean }) {
  const { marksVersion } = useApp();
  const { generation } = useCatalog();
  // The report depends on marks and the loaded graph; reload when either changes.
  const report = useAnalysis(() => api.tier0(5), `tier0|${marksVersion}|${generation}`, active);
  const r = report.data;

  return (
    <div className="tab-body">
      <div className="section-head">
        <h3>Paths to Tier Zero</h3>
        <button type="button" className="small" onClick={report.reload} disabled={report.loading}>
          {report.loading ? "Analysing…" : "Refresh"}
        </button>
      </div>
      <p className="muted small-text">Who can reach your most critical objects, and the cheapest ways in.</p>
      <StatusView state={report} what="Tier Zero exposure" />
      {r && (
        <>
          <p>
            <strong>{fmt.format(r.exposed_principals)}</strong> <Term k="principals">principals</Term> have a path to{" "}
            <Term k="tier0">Tier Zero</Term> ({fmt.format(r.tier0_nodes)} objects), up to {r.max_depth} steps long.
          </p>
          {r.exposure.some((x) => x.counted) && (
            <p className="muted small-text">
              {r.exposure
                .filter((x) => x.counted && x.with_path > 0)
                .sort((a, b) => b.with_path - a.with_path)
                .map((x) => `${kindShort(x.kind)} ${fmt.format(x.with_path)}`)
                .join(" · ")}
            </p>
          )}
          <p className="small-text">
            <a href={routeHref("zones", "tier0")}>
              Exposure by kind and <Term k="chokePoint">choke points</Term> → Zones › Tier Zero
            </a>
          </p>
          <CheapestToTier0 key={generation} />
        </>
      )}
    </div>
  );
}
