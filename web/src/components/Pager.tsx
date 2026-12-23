import { useEffect, useRef } from "react";

/**
 * Prev / next pager for offset-based API lists. When the list got shorter and the
 * page is past its end, it moves to the last page there is.
 */
export function Pager({ offset, total, onChange, page }: { offset: number; total: number; onChange: (o: number) => void; page: number }) {
  const change = useRef(onChange);
  change.current = onChange;
  useEffect(() => {
    if (offset > 0 && offset >= total) change.current(Math.max(0, Math.ceil(total / page) - 1) * page);
  }, [offset, total, page]);
  if (total <= page) return null;
  return (
    <div className="pager" role="group" aria-label="Pages">
      <button type="button" className="small" disabled={offset === 0} onClick={() => onChange(Math.max(0, offset - page))}>
        ← Prev
      </button>
      <span className="small-text num">
        {offset + 1}–{Math.min(total, offset + page)} of {total.toLocaleString()}
      </span>
      <button type="button" className="small" disabled={offset + page >= total} onClick={() => onChange(offset + page)}>
        Next →
      </button>
    </div>
  );
}
