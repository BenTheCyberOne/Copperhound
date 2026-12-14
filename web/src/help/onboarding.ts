// "Understand your environment": a short checklist for a first look at the
// data, ticked off as the user visits each place. Kept per user in this
// browser (localStorage); Help → Start here shows it again at any time.

import { useCallback, useEffect, useState } from "react";
import { readLocal, writeLocal } from "../hooks/localStore";
import { parseHash, type Route } from "../hooks/useRoute";

export interface Step {
  id: string;
  title: string;
  /** One or two plain sentences. */
  text: string;
  /** Whether visiting `route` completes the step. */
  done?: (r: Route) => boolean;
  /** Admins only. */
  admin?: boolean;
}

/** The analysis steps: what the numbers mean, one finding, Tier Zero, one path, a fix, the report. */
export const ANALYSIS_STEPS: Step[] = [
  {
    id: "headline",
    title: "Read your headline",
    text: "The percentage on Findings is the share of enabled accounts and computers with some attack path to Tier Zero, the objects that control everything. Lower is better.",
  },
  {
    id: "finding",
    title: "Open your top finding",
    text: "Each finding says what is wrong, why it matters, how to fix it, and exactly which objects are affected.",
    done: (r) => r.view === "findings" && !!r.id,
  },
  {
    id: "tier0",
    title: "See what counts as Tier Zero",
    text: "Tier Zero → Members lists your Tier Zero objects, each with the reason it is there.",
    done: (r) => r.view === "zones",
  },
  {
    id: "path",
    title: "Walk one attack path",
    text: "Explore → Path: pick an ordinary user, choose Any Tier Zero object, then read each step (ⓘ explains it).",
    // Ticked by the top bar when the Path tab is open (the tab is not in the URL).
  },
  {
    id: "fix",
    title: "Try a fix",
    text: "Add a finding's relationships to the fix list, then Run simulation on Remediation to see how many principals lose their path.",
    done: (r) => r.view === "remediation",
  },
  {
    id: "report",
    title: "Share it",
    text: "Reports → Executive summary: the grade, the biggest risks and what to fix first, for a manager.",
    done: (r) => r.view === "reports",
  },
];

/** First-day setup for administrators. */
export const ADMIN_STEPS: Step[] = [
  { id: "mfa", title: "Protect your own account", text: "Change the first password and turn on two-factor sign-in (Account).", done: (r) => r.view === "account", admin: true },
  { id: "users", title: "Add your team", text: "Admin → Users: viewers read, analysts also mark, upload and accept risks.", done: (r) => r.view === "admin" && (r.id ?? "users") === "users", admin: true },
  { id: "gaps", title: "Check what is missing", text: "Data → Data quality and Not checked: findings the data can't support yet.", done: (r) => r.view === "data", admin: true },
  { id: "collect", title: "Collect on a schedule", text: "Admin → Collectors: a scheduled SharpHound/AzureHound upload, or the built-in LDAP collector.", done: (r) => r.view === "admin" && r.id === "collectors", admin: true },
  { id: "alerts", title: "Get alerts and a weekly report", text: "Admin → Notifications: a channel (email, Slack, Teams, webhook), then alert rules and a schedule.", done: (r) => r.view === "admin" && r.id === "notifications", admin: true },
];

interface Stored {
  done: string[];
  /** The Findings card was hidden ("Hide"): the top bar shows a small pill instead. */
  hidden: boolean;
  /** "Don't show again": no card and no pill (Help → Start here still lists it). */
  never: boolean;
}

const EMPTY: Stored = { done: [], hidden: false, never: false };
const keyFor = (user: string) => `ch.onboarding.v1.${user}`;
const CHANGE = "copperhound:onboarding";

function load(user: string): Stored {
  return { ...EMPTY, ...readLocal<Partial<Stored>>(keyFor(user), {}) };
}

function save(user: string, s: Stored) {
  writeLocal(keyFor(user), s);
  window.dispatchEvent(new CustomEvent(CHANGE));
}

/** Tick steps by the page the user is on; mount once (top bar). */
export function useOnboardingTracker(user: string | null) {
  useEffect(() => {
    if (!user) return;
    const check = () => {
      const r = parseHash(window.location.hash);
      const s = load(user);
      const hit = [...ANALYSIS_STEPS, ...ADMIN_STEPS].filter((st) => st.done?.(r) && !s.done.includes(st.id)).map((st) => st.id);
      if (hit.length) save(user, { ...s, done: [...s.done, ...hit] });
    };
    check();
    window.addEventListener("hashchange", check);
    return () => window.removeEventListener("hashchange", check);
  }, [user]);
}

export function useOnboarding(user: string | null) {
  const [s, setS] = useState<Stored>(() => (user ? load(user) : EMPTY));
  useEffect(() => {
    if (!user) return;
    const reload = () => setS(load(user));
    reload();
    window.addEventListener(CHANGE, reload);
    window.addEventListener("storage", reload);
    return () => {
      window.removeEventListener(CHANGE, reload);
      window.removeEventListener("storage", reload);
    };
  }, [user]);
  const update = useCallback((patch: Partial<Stored>) => user && save(user, { ...load(user), ...patch }), [user]);
  const markDone = useCallback(
    (id: string) => {
      if (!user) return;
      const cur = load(user);
      if (!cur.done.includes(id)) save(user, { ...cur, done: [...cur.done, id] });
    },
    [user],
  );
  const doneCount = ANALYSIS_STEPS.filter((st) => s.done.includes(st.id)).length;
  return { ...s, doneCount, total: ANALYSIS_STEPS.length, update, markDone };
}
