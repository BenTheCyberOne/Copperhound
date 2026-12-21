// Minimal hash router so every view is deep-linkable, e.g. #/findings/dcsync-non-tier0
// or #/posture?from=snap-0001&to=snap-0009.

import { useEffect, useState } from "react";

export const VIEWS = ["explore", "filter", "findings", "identities", "detection", "remediation", "posture", "zones", "alerts", "data", "reports", "account", "admin"] as const;
export type View = (typeof VIEWS)[number];

export interface Route {
  view: View;
  /** Second path segment, e.g. a finding or zone id. */
  id: string | null;
  params: URLSearchParams;
  /** The address named a view that does not exist (e.g. #/nope): show "Page not found". */
  notFound?: boolean;
}

/** Addresses handled outside the view router (preferences dialog, SSO callback). */
const SPECIAL = ["settings", "sso", "login"];

/** A hand-edited address can hold a broken escape (`100%`): kept as typed, so it reads as not found. */
function decodeSegment(s: string): string {
  try {
    return decodeURIComponent(s);
  } catch {
    return s;
  }
}

export function parseHash(hash: string): Route {
  const raw = hash.replace(/^#\/?/, "");
  const [path = "", query = ""] = raw.split("?");
  const [first, second] = path.split("/").map(decodeSegment);
  const known = (VIEWS as readonly string[]).includes(first ?? "");
  const view = known ? (first as View) : "explore";
  const notFound = !known && !!first && !SPECIAL.includes(first);
  return { view, id: view === first && second ? second : null, params: new URLSearchParams(query), ...(notFound ? { notFound } : {}) };
}

export function routeHref(view: View, id?: string | null, params?: Record<string, string>): string {
  const qs = params ? new URLSearchParams(params).toString() : "";
  return `#/${view}${id ? `/${encodeURIComponent(id)}` : ""}${qs ? `?${qs}` : ""}`;
}

export function navigate(view: View, id?: string | null, params?: Record<string, string>): void {
  const href = routeHref(view, id, params);
  if (window.location.hash !== href) window.location.hash = href;
}

export function useRoute(): Route {
  const [route, setRoute] = useState(() => parseHash(window.location.hash));
  useEffect(() => {
    const onChange = () => setRoute(parseHash(window.location.hash));
    window.addEventListener("hashchange", onChange);
    return () => window.removeEventListener("hashchange", onChange);
  }, []);
  return route;
}

/**
 * A page with unsaved edits can hold navigation: return true to stop the change (the page
 * then restores the address itself and asks). Registered when this module loads, so it runs
 * before every other hashchange listener, the router's included.
 */
type Blocker = (target: string) => boolean;
let blocker: Blocker | null = null;

window.addEventListener("hashchange", (e) => {
  if (blocker?.(window.location.hash)) e.stopImmediatePropagation();
});

/** Installs a navigation blocker; call the returned function to remove it. */
export function blockNavigation(b: Blocker): () => void {
  blocker = b;
  return () => {
    if (blocker === b) blocker = null;
  };
}
