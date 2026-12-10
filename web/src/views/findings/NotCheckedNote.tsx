import { useEffect, useState } from "react";
import { api } from "../../api/client";
import type { NotChecked } from "../../api/types";
import { routeHref } from "../../hooks/useRoute";

/** "N findings weren't checked": the data they need isn't loaded (GET /quality). */
export function NotCheckedNote({ generation }: { generation: number | null }) {
  const [gaps, setGaps] = useState<NotChecked[] | null>(null);
  useEffect(() => {
    let live = true;
    api.quality().then(
      (q) => live && setGaps(q.not_checked ?? []),
      () => live && setGaps(null),
    );
    return () => {
      live = false;
    };
  }, [generation]);
  if (!gaps || gaps.length === 0) return null;
  const count = new Set(gaps.flatMap((g) => g.findings.map((f) => f.id))).size;
  const labels = gaps.map((g) => g.label);
  const what =
    labels.length > 3
      ? `${labels.length} kinds of data`
      : labels.length > 1
        ? `${labels.slice(0, -1).join(", ")} and ${labels[labels.length - 1]}`
        : labels[0];
  return (
    <p className="muted small-text not-checked-note">
      {count} {count === 1 ? "finding wasn't" : "findings weren't"} checked because their data isn&apos;t loaded ({what}).{" "}
      <a href={routeHref("data", "not-checked")}>What&apos;s missing</a>
    </p>
  );
}
