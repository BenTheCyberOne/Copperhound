import { useEffect, useState } from "react";
import { api } from "../api/client";
import type { UpdateStatus } from "../api/types";
import { routeHref } from "../hooks/useRoute";
import { useSession } from "../state/SessionContext";

/** Fired when the update settings or result change, so the badge re-reads them. */
export const UPDATES_EVENT = "copperhound:updates";
const EVERY_MS = 6 * 3600_000;

/** Top bar: the version, plus "vX available" when the optional update check found a newer release. */
export function UpdateBadge({ version }: { version: string }) {
  const { atLeast } = useSession();
  const [s, setS] = useState<UpdateStatus | null>(null);

  useEffect(() => {
    let live = true;
    const load = () => api.updates().then((u) => live && setS(u), () => undefined);
    void load();
    const t = window.setInterval(() => void load(), EVERY_MS);
    window.addEventListener(UPDATES_EVENT, load);
    return () => {
      live = false;
      window.clearInterval(t);
      window.removeEventListener(UPDATES_EVENT, load);
    };
  }, []);

  const newer = s?.enabled && s.newer && s.latest;
  return (
    <span className="topbar-version small-text">
      <span className="muted">v{version}</span>
      {newer && (
        <a
          className="update-pill"
          href={s.url ?? (atLeast("admin") ? routeHref("admin", "settings", { tab: "system" }) : "#")}
          target={s.url ? "_blank" : undefined}
          rel="noreferrer noopener"
          title={`${s.latest} is available${s.published_at ? `, released ${new Date(s.published_at).toLocaleDateString()}` : ""}. Opens the release notes; see Help → Docs → Upgrading before updating.`}
        >
          {s.latest} available
        </a>
      )}
    </span>
  );
}
