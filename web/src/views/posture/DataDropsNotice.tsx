import type { DataDrop } from "../../api/types";
import { kindShort } from "../../graph/kinds";

const fmt = new Intl.NumberFormat();

/** Warning that collected data shrank: findings that need it may look fixed. */
export function DataDropsNotice({ drops, what }: { drops: DataDrop[]; what: string }) {
  if (drops.length === 0) return null;
  return (
    <div className="notice warn data-drops" role="alert">
      <span>
        <strong>Collected data shrank {what}.</strong>{" "}
        {drops.map((d, i) => (
          <span key={`${d.kind}|${d.domain ?? ""}`}>
            {i > 0 && "; "}
            {kindShort(d.kind)} data{d.domain ? ` of ${d.domain}` : ""} shrank from {fmt.format(d.before)} to {fmt.format(d.after)} objects
          </span>
        ))}
        . Findings that need it may look fixed: check the collection before counting them as resolved.
      </span>
    </div>
  );
}
