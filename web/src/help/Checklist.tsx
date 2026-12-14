import { navigate, routeHref } from "../hooks/useRoute";
import { useApp } from "../state/AppContext";
import { useSession } from "../state/SessionContext";
import { openHelp } from "./events";
import { ADMIN_STEPS, ANALYSIS_STEPS, useOnboarding, type Step } from "./onboarding";

/** Where each step's link goes. */
function useStepAction(topFinding: string | null) {
  const { setTab } = useApp();
  return (s: Step): { href?: string; label: string; onClick?: () => void } => {
    switch (s.id) {
      case "headline":
        return { label: "What is Tier Zero?", onClick: () => openHelp({ tab: "glossary", term: "tier0" }) };
      case "finding":
        return { href: topFinding ? routeHref("findings", topFinding) : routeHref("findings"), label: "Open it" };
      case "tier0":
        return { href: routeHref("zones", "tier0"), label: "Tier Zero members" };
      case "path":
        return {
          label: "Open the Path tab",
          onClick: () => {
            setTab("path");
            navigate("explore");
          },
        };
      case "fix":
        return { href: routeHref("remediation"), label: "Remediation" };
      case "report":
        return { href: routeHref("reports"), label: "Reports" };
      case "mfa":
        return { href: routeHref("account"), label: "Account" };
      case "users":
        return { href: routeHref("admin", "users"), label: "Users" };
      case "gaps":
        return { href: routeHref("data"), label: "Data" };
      case "collect":
        return { href: routeHref("admin", "collectors"), label: "Collectors" };
      default:
        return { href: routeHref("admin", "notifications"), label: "Notifications" };
    }
  };
}

function StepList({
  steps,
  done,
  onDone,
  topFinding,
  compact = false,
}: {
  steps: Step[];
  done: string[];
  onDone: (id: string) => void;
  topFinding: string | null;
  /** One line per step; only the next step to do is explained (keeps Findings above the fold). */
  compact?: boolean;
}) {
  const action = useStepAction(topFinding);
  const next = steps.find((s) => !done.includes(s.id))?.id;
  return (
    <ol className={`checklist ${compact ? "compact" : ""}`}>
      {steps.map((s) => {
        const ok = done.includes(s.id);
        const a = action(s);
        const explain = !compact || s.id === next;
        return (
          <li key={s.id} className={`${ok ? "done" : ""} ${s.id === next ? "next" : ""}`}>
            <span className="check" aria-hidden="true">
              {ok ? "✓" : ""}
            </span>
            <div>
              <strong>{s.title}</strong>
              {ok && <span className="sr-only"> (done)</span>}
              {explain && <p className="muted small-text">{s.text}</p>}
              <div className={`row gap wrap ${explain ? "" : "inline-actions"}`}>
                {a.href ? (
                  <a href={a.href} onClick={() => onDone(s.id)}>
                    {a.label}
                  </a>
                ) : (
                  <button
                    type="button"
                    className="link-btn"
                    onClick={() => {
                      onDone(s.id);
                      a.onClick?.();
                    }}
                  >
                    {a.label}
                  </button>
                )}
                {!ok && s.id === "headline" && (
                  <button type="button" className="link-btn" onClick={() => onDone(s.id)}>
                    Got it
                  </button>
                )}
              </div>
            </div>
          </li>
        );
      })}
    </ol>
  );
}

/** The "Understand your environment" card on Findings (and its Help copy, `inHelp`). */
export function Checklist({ topFinding, inHelp = false }: { topFinding: string | null; inHelp?: boolean }) {
  const { username, role } = useSession();
  const o = useOnboarding(username);
  if (!inHelp && (o.hidden || o.never || o.doneCount === o.total)) return null;
  return (
    <section className={inHelp ? "checklist-help" : "card checklist-card"} aria-labelledby="checklist-title">
      <div className="checklist-head">
        <h2 id="checklist-title">
          Understand your environment{" "}
          <span className="muted small-text">
            {o.doneCount} of {o.total} done
          </span>
        </h2>
        {!inHelp && (
          <div className="row gap">
            <button type="button" className="small" onClick={() => o.update({ hidden: true })} title="Hide it; Getting started in the top bar brings it back">
              Hide
            </button>
            <button type="button" className="small" onClick={() => o.update({ never: true })} title="Help → Start here still lists it">
              Don't show again
            </button>
          </div>
        )}
      </div>
      <StepList steps={ANALYSIS_STEPS} done={o.done} onDone={o.markDone} topFinding={topFinding} compact={!inHelp} />
      {inHelp && role === "admin" && (
        <>
          <h3>Set up (administrators)</h3>
          <StepList steps={ADMIN_STEPS} done={o.done} onDone={o.markDone} topFinding={topFinding} />
        </>
      )}
      {inHelp && (
        <p className="muted small-text">
          New to attack paths?{" "}
          <button type="button" className="link-btn" onClick={() => openHelp({ tab: "docs", doc: "USER_GUIDE.md", anchor: "your-first-15-minutes" })}>
            Your first 15 minutes
          </button>{" "}
          in the user guide walks through the same steps.
        </p>
      )}
    </section>
  );
}

/** Top-bar pill shown while the hidden checklist is unfinished. */
export function ChecklistPill() {
  const { username } = useSession();
  const o = useOnboarding(username);
  if (!o.hidden || o.never || o.doneCount === o.total) return null;
  return (
    <button type="button" className="small checklist-pill" onClick={() => {
        o.update({ hidden: false });
        navigate("findings");
      }}
      title="Show the getting-started checklist on Findings">
      Getting started {o.doneCount}/{o.total}
    </button>
  );
}
