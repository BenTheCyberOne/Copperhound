import { useEffect, useId, useRef, useState, type CSSProperties, type ReactNode } from "react";
import { openHelp } from "../help/events";
import { glossaryEntry, type GlossaryKey } from "../util/glossary";

const WIDTH = 300;

/**
 * A term with its plain-words explanation: hover, focus + Enter, or tap opens
 * a small popover (works on touch screens and with the keyboard; a click
 * inside a link explains instead of navigating). Esc or a click outside closes it.
 */
export function Term({ k, children }: { k: GlossaryKey; children: ReactNode }) {
  const [pos, setPos] = useState<CSSProperties | null>(null);
  const ref = useRef<HTMLSpanElement>(null);
  const hover = useRef<number | null>(null);
  const id = useId();
  const { name, text } = glossaryEntry(k);

  const show = () => {
    const r = ref.current?.getBoundingClientRect();
    if (!r) return;
    const width = Math.min(WIDTH, window.innerWidth - 16);
    const left = Math.max(8, Math.min(r.left, window.innerWidth - width - 8));
    const below = r.bottom + 6;
    // Open upwards when there is no room below.
    setPos(window.innerHeight - below < 140 ? { left, bottom: window.innerHeight - r.top + 6, width } : { left, top: below, width });
  };
  const hide = () => setPos(null);
  const toggle = () => (pos ? hide() : show());

  useEffect(() => {
    if (!pos) return;
    const onDown = (e: MouseEvent) => {
      if (!ref.current?.contains(e.target as Node)) hide();
    };
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") hide();
    };
    window.addEventListener("mousedown", onDown);
    window.addEventListener("keydown", onKey);
    window.addEventListener("scroll", hide, true);
    window.addEventListener("resize", hide);
    return () => {
      window.removeEventListener("mousedown", onDown);
      window.removeEventListener("keydown", onKey);
      window.removeEventListener("scroll", hide, true);
      window.removeEventListener("resize", hide);
    };
  }, [pos]);

  const stop = (e: { preventDefault: () => void; stopPropagation: () => void }) => {
    e.preventDefault();
    e.stopPropagation();
  };

  return (
    <span
      className="term-wrap"
      ref={ref}
      onMouseEnter={() => {
        if (hover.current) window.clearTimeout(hover.current);
        hover.current = pos ? null : window.setTimeout(show, 350);
      }}
      onMouseLeave={() => {
        // A short grace period, so the pointer can cross the gap to the popover.
        if (hover.current) window.clearTimeout(hover.current);
        hover.current = window.setTimeout(hide, 250);
      }}
    >
      <span
        className="term"
        role="button"
        tabIndex={0}
        aria-expanded={!!pos}
        aria-describedby={pos ? id : undefined}
        onClick={(e) => {
          stop(e);
          toggle();
        }}
        onKeyDown={(e) => {
          if (e.key === "Enter" || e.key === " ") {
            stop(e);
            toggle();
          }
        }}
      >
        {children}
      </span>
      {pos && (
        <span role="tooltip" id={id} className="term-pop" style={pos} onClick={stop}>
          <strong>{name}</strong>
          <span>{text}</span>
          <button
            type="button"
            className="link-btn"
            onClick={(e) => {
              stop(e);
              hide();
              openHelp({ tab: "glossary", term: k });
            }}
          >
            All terms (glossary)
          </button>
        </span>
      )}
    </span>
  );
}
