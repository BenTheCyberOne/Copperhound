// Details of a clicked canvas edge, shown in the details drawer (not over the
// canvas, where it would cover the derivation it draws).

import { useApp } from "../state/AppContext";
import { useCatalog } from "../state/CatalogContext";
import { useFixList } from "../state/FixListContext";
import { Derivation } from "./Derivation";
import { EdgeHelpView } from "./EdgeHelp";
import { KindBadge } from "./KindBadge";
import { SessionInfo } from "./SessionInfo";

/** Every kind between the two ends of `edgeKey`, the clicked one first, with its help. */
export function EdgeDetails({ edgeKey, onSelectNode }: { edgeKey: string; onSelectNode: (id: number) => void }) {
  const { store, notify } = useApp();
  const { isComposite } = useCatalog();
  const fixList = useFixList();
  const g = store.graph;
  if (!g.hasEdge(edgeKey)) return <p className="muted pad">This edge is no longer on the canvas.</p>;
  const s = g.source(edgeKey);
  const d = g.target(edgeKey);
  const src = g.getNodeAttribute(s, "node");
  const dst = g.getNodeAttribute(d, "node");
  const kinds = g.edges(s, d).map((e) => g.getEdgeAttribute(e, "kind"));
  const clicked = g.getEdgeAttribute(edgeKey, "kind");
  const ordered = [clicked, ...kinds.filter((k) => k !== clicked)];
  return (
    <div className="drawer-body edge-details">
      <div className="edge-ends">
        <button type="button" className="hop-node" onClick={() => onSelectNode(src.id)} title="Show details">
          <KindBadge kind={src.kind} />
          <span className="ellipsis">{src.name}</span>
        </button>
        <span className="muted" aria-hidden="true">
          ↓
        </span>
        <button type="button" className="hop-node" onClick={() => onSelectNode(dst.id)} title="Show details">
          <KindBadge kind={dst.kind} />
          <span className="ellipsis">{dst.name}</span>
        </button>
      </div>
      {ordered.map((kind) => (
        <div key={kind} className="edge-panel-kind">
          <EdgeHelpView kind={kind} />
          {isComposite(kind) && <Derivation key={`${src.id}-${dst.id}-${kind}`} src={src.id} dst={dst.id} kind={kind} />}
          {kind === "HasSession" && <SessionInfo src={src.id} dst={dst.id} />}
          <button
            type="button"
            className="small"
            onClick={() => {
              const added = fixList.addEdges([{ src, dst, kind }]);
              notify(added > 0 ? `Added ${kind} edge to the fix list (Remediation).` : "That edge is already in the fix list.");
            }}
          >
            Add to fix list
          </button>
        </div>
      ))}
    </div>
  );
}
