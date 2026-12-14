// Opening Help from anywhere: dispatch `copperhound:help` (the `?` key, links,
// glossary popovers); the Help panel in the top bar listens for it.

export type HelpTab = "start" | "glossary" | "docs" | "shortcuts" | "about";

export interface HelpRequest {
  tab?: HelpTab;
  /** A bundled document (`EDGES.md`) to open, optionally at an anchor. */
  doc?: string;
  anchor?: string;
  /** A glossary key to highlight. */
  term?: string;
}

export const HELP_EVENT = "copperhound:help";

export function openHelp(req: HelpRequest = {}): void {
  window.dispatchEvent(new CustomEvent<HelpRequest>(HELP_EVENT, { detail: req }));
}
