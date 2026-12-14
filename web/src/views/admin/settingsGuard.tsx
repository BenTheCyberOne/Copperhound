// Admin → Settings: the page-wide "unsaved changes" bar and navigation guard. Each panel
// reports whether its form differs from what the server has, with its own save and discard.

import { createContext, useContext, useEffect, useRef } from "react";
import type { SettingsResponse } from "../../api/types";

export interface UnsavedEntry {
  label: string;
  /** Resolves false when saving failed (the panel shows why). */
  save: () => Promise<boolean>;
  discard: () => void;
}

export interface SettingsPage {
  report: (key: string, entry: UnsavedEntry | null) => void;
  /**
   * The newest GET/PUT /settings answer. PUT /settings replaces the whole object, so every
   * section saves on top of this, never on top of an older copy another save has replaced.
   */
  latest: () => SettingsResponse;
  /** Store a PUT /settings answer (updates `latest` at once). */
  saved: (r: SettingsResponse) => void;
}

export const SettingsPageContext = createContext<SettingsPage | null>(null);

export function useSettingsPage(): SettingsPage {
  const v = useContext(SettingsPageContext);
  if (!v) throw new Error("useSettingsPage must be used inside the Settings page");
  return v;
}

/** Report this panel's unsaved state to the page while it is dirty. */
export function useUnsaved(key: string, label: string, dirty: boolean, save: () => Promise<boolean>, discard: () => void): void {
  const ctx = useContext(SettingsPageContext);
  const fns = useRef({ save, discard });
  fns.current = { save, discard };
  useEffect(() => {
    ctx?.report(key, dirty ? { label, save: () => fns.current.save(), discard: () => fns.current.discard() } : null);
  }, [ctx, key, label, dirty]);
  useEffect(() => () => ctx?.report(key, null), [ctx, key]);
}
