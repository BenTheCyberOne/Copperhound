import { EmptyState, NotFound } from "../../components/StatusView";
import { routeHref } from "../../hooks/useRoute";
import { useSession } from "../../state/SessionContext";
import { AuditView } from "./AuditView";
import { CollectorsView } from "./CollectorsView";
import { NotificationsView } from "./NotificationsView";
import { ServerSettingsView } from "./ServerSettingsView";
import { SsoView } from "./SsoView";
import { UsersView } from "./UsersView";

/** The admin sections, shown as one rail item ("Admin") with these tabs on the page. */
export const ADMIN_SECTIONS = [
  { id: "users", label: "Users" },
  { id: "sso", label: "SSO" },
  { id: "collectors", label: "Collectors" },
  { id: "notifications", label: "Notifications" },
  { id: "audit", label: "Audit log" },
  { id: "settings", label: "Settings" },
] as const;

/** #/admin/users | #/admin/sso | #/admin/notifications?tab=… | #/admin/audit | #/admin/settings?tab=… */
export function AdminView({ section, params }: { section: string | null; params: URLSearchParams }) {
  const { atLeast, role } = useSession();
  if (!atLeast("admin")) {
    return (
      <div className="view-page">
        <EmptyState icon="lock" title="Administrators only">
          This page needs the admin role; you are signed in as {role}. Ask an administrator if you need access.
        </EmptyState>
      </div>
    );
  }
  const current = section ?? "users";
  const known = ADMIN_SECTIONS.some((s) => s.id === current);
  return (
    <div className="admin-page">
      <nav className="admin-nav" aria-label="Admin sections">
        <span className="admin-nav-title">Admin</span>
        <div className="admin-nav-links x-scroll">
          {ADMIN_SECTIONS.map((s) => (
            <a key={s.id} href={routeHref("admin", s.id)} className={current === s.id ? "active" : ""} aria-current={current === s.id ? "page" : undefined}>
              {s.label}
            </a>
          ))}
        </div>
      </nav>
      {!known && (
        <NotFound title={`No admin page "${current}"`} backHref={routeHref("admin", "users")} backLabel="Go to Users">
          Pick a section above.
        </NotFound>
      )}
      {current === "users" && <UsersView />}
      {current === "sso" && <SsoView />}
      {current === "collectors" && <CollectorsView />}
      {current === "notifications" && <NotificationsView tab={params.get("tab")} />}
      {current === "audit" && <AuditView />}
      {current === "settings" && <ServerSettingsView tab={params.get("tab")} />}
    </div>
  );
}
