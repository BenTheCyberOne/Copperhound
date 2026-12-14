import { useEffect, useState, type ReactNode } from "react";
import type { Role } from "../api/types";
import { routeHref, type Route, type View } from "../hooks/useRoute";
import { useFixList } from "../state/FixListContext";
import { useSession } from "../state/SessionContext";

type IconName = View | "more";

const ICONS: Record<IconName, ReactNode> = {
  reports: (
    <>
      <path d="M6 3h9l4 4v14H6z" />
      <path d="M15 3v4h4M9 12h7M9 16h7M9 8h3" />
    </>
  ),
  account: (
    <>
      <circle cx="12" cy="8" r="4" />
      <path d="M4 21c1-4.5 4.3-6.5 8-6.5s7 2 8 6.5" />
    </>
  ),
  admin: (
    <>
      <circle cx="12" cy="12" r="3" />
      <path d="M12 2.5v3M12 18.5v3M2.5 12h3M18.5 12h3M5.3 5.3l2.1 2.1M16.6 16.6l2.1 2.1M5.3 18.7l2.1-2.1M16.6 7.4l2.1-2.1" />
    </>
  ),
  filter: (
    <>
      <path d="M4 5h16l-6 7.5V19l-4 1.5v-8z" />
    </>
  ),
  alerts: (
    <>
      <path d="M6 16V11a6 6 0 0 1 12 0v5l1.5 2h-15z" />
      <path d="M10 20.5a2.2 2.2 0 0 0 4 0" />
    </>
  ),
  explore: (
    <>
      <circle cx="6" cy="7" r="2.2" />
      <circle cx="18" cy="6" r="2.2" />
      <circle cx="12" cy="17" r="2.2" />
      <path d="M8 7.5l8-1M7 9l4 6M17 8l-4 7" />
    </>
  ),
  findings: (
    <>
      <path d="M12 3l8 3v6c0 4.5-3.4 8-8 9-4.6-1-8-4.5-8-9V6z" />
      <path d="M12 8v5M12 16v.5" />
    </>
  ),
  identities: (
    <>
      <circle cx="10" cy="8" r="3.5" />
      <path d="M3.5 20c.8-4 3.3-6 6.5-6 1.4 0 2.6.4 3.6 1.1" />
      <path d="M18 12.5l3 1.2v2.6c0 2-1.3 3.4-3 3.9-1.7-.5-3-1.9-3-3.9v-2.6z" />
    </>
  ),
  detection: (
    <>
      <path d="M2.5 12s3.5-6.5 9.5-6.5 9.5 6.5 9.5 6.5-3.5 6.5-9.5 6.5S2.5 12 2.5 12z" />
      <circle cx="12" cy="12" r="3" />
    </>
  ),
  remediation: (
    <>
      <path d="M4 20l7-7" />
      <path d="M14.5 4.5a4 4 0 0 0 5 5L17 12l-5-5z" />
      <path d="M9 11l4 4" />
    </>
  ),
  posture: (
    <>
      <path d="M4 20V4M4 20h16" />
      <path d="M7 15l4-4 3 3 5-6" />
    </>
  ),
  zones: (
    <>
      <circle cx="12" cy="12" r="8" />
      <circle cx="12" cy="12" r="4.5" />
      <circle cx="12" cy="12" r="1.2" />
    </>
  ),
  data: (
    <>
      <ellipse cx="12" cy="6" rx="7" ry="2.5" />
      <path d="M5 6v12c0 1.4 3.1 2.5 7 2.5s7-1.1 7-2.5V6M5 12c0 1.4 3.1 2.5 7 2.5s7-1.1 7-2.5" />
    </>
  ),
  more: (
    <>
      <circle cx="5.5" cy="12" r="1.4" />
      <circle cx="12" cy="12" r="1.4" />
      <circle cx="18.5" cy="12" r="1.4" />
    </>
  ),
};

/**
 * `global`: graph-wide pages, closed to accounts limited to some environments.
 * `primary`: kept in the bottom bar on phones; the rest go under "More".
 */
const ITEMS: { view: View; label: string; need?: Role; global?: boolean; primary?: boolean; title?: string }[] = [
  { view: "explore", label: "Explore", primary: true },
  { view: "filter", label: "Properties", title: "Property search: find objects by kind and properties, without writing a query" },
  { view: "findings", label: "Findings", primary: true },
  { view: "identities", label: "Identities", primary: true },
  { view: "detection", label: "Detection" },
  { view: "remediation", label: "Remediation", primary: true },
  { view: "posture", label: "Posture", global: true },
  { view: "zones", label: "Tier Zero", title: "Tier Zero and other zones" },
  { view: "data", label: "Data", global: true },
  { view: "reports", label: "Reports" },
  { view: "alerts", label: "Alerts", need: "analyst", global: true },
];

/** Phone layout: the rail becomes a bottom bar with a "More" sheet. */
const PHONE = "(max-width: 900px)";

function Icon({ name }: { name: IconName }) {
  return (
    <svg viewBox="0 0 24 24" width="20" height="20" aria-hidden="true" className="rail-icon">
      {ICONS[name]}
    </svg>
  );
}

/** Left navigation rail; views are hash links so they can be shared and bookmarked. */
export function NavRail({ route }: { route: Route }) {
  const { size } = useFixList();
  const { atLeast, scoped } = useSession();
  const [more, setMore] = useState(false);
  const current = route.view;
  // Close the "More" sheet on navigation and when leaving the phone layout.
  useEffect(() => setMore(false), [route]);
  useEffect(() => {
    const mq = window.matchMedia?.(PHONE);
    if (!mq) return;
    const onChange = () => !mq.matches && setMore(false);
    mq.addEventListener("change", onChange);
    return () => mq.removeEventListener("change", onChange);
  }, []);
  const items = ITEMS.filter((i) => (!i.need || atLeast(i.need)) && !(scoped && i.global));
  const secondaryActive = items.some((i) => !i.primary && i.view === current) || current === "admin";
  return (
    <nav className={`rail ${more ? "more-open" : ""}`} aria-label="Views">
      {items.map((i) => (
        <a
          key={i.view}
          href={routeHref(i.view)}
          className={`rail-item ${i.primary ? "" : "rail-secondary"} ${current === i.view ? "active" : ""}`}
          aria-current={current === i.view ? "page" : undefined}
          title={i.title}
        >
          <Icon name={i.view} />
          <span className="rail-label">{i.label}</span>
          {i.view === "remediation" && size > 0 && (
            <span className="rail-badge" aria-label={`${size} items in the fix list`}>
              {size}
            </span>
          )}
        </a>
      ))}
      {/* Admin pages are hidden for other roles; the server refuses them anyway. The
          sections (users, SSO, collectors, …) are tabs on the Admin page itself. */}
      {atLeast("admin") && (
        <a
          href={routeHref("admin")}
          className={`rail-item rail-secondary rail-admin ${current === "admin" ? "active" : ""}`}
          aria-current={current === "admin" ? "page" : undefined}
          title="Users, SSO, collectors, notifications, audit log and server settings"
        >
          <Icon name="admin" />
          <span className="rail-label">Admin</span>
        </a>
      )}
      <span className="spacer" />
      <button
        type="button"
        className={`rail-item rail-more ${secondaryActive && !more ? "active" : ""}`}
        aria-expanded={more}
        onClick={() => setMore((m) => !m)}
      >
        <Icon name="more" />
        <span className="rail-label">More</span>
      </button>
    </nav>
  );
}
