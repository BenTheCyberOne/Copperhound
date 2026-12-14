import { useCallback, useEffect, useState, type FormEvent } from "react";
import { api, errorMessage } from "../../api/client";
import { ROLES, type ApiTokenInfo, type Environment, type Role, type RoleInfo, type UserInfo } from "../../api/types";
import { Modal } from "../../components/Modal";
import { useApp } from "../../state/AppContext";
import { ROLE_LABEL, RoleBadge, useSession } from "../../state/SessionContext";
import { when } from "../../util/format";
import { TokenTable } from "../AccountView";
import { useConfirm } from "../../components/ConfirmDialog";
import { routeHref } from "../../hooks/useRoute";

const MIN_PASSWORD = 12;

const limitable = (r: Role) => r === "viewer" || r === "analyst";

/** Checkboxes for the domains and tenants an account may see; none ticked = all. */
function EnvironmentPicker({ envs, value, onChange }: { envs: Environment[]; value: string[]; onChange: (v: string[]) => void }) {
  if (envs.length === 0) return <p className="muted small-text">No domains or tenants loaded yet.</p>;
  const on = (id: string) => value.some((v) => v.toUpperCase() === id.toUpperCase());
  return (
    <div className="form-stack env-picker">
      {envs.map((e) => (
        <label key={e.id} className="check">
          <input
            type="checkbox"
            checked={on(e.id)}
            onChange={(x) => onChange(x.target.checked ? [...value, e.id] : value.filter((v) => v.toUpperCase() !== e.id.toUpperCase()))}
          />
          {e.name} <span className="muted small-text">{e.kind === "ad" ? "domain" : "tenant"}</span>
        </label>
      ))}
    </div>
  );
}

/** "All" or the names of the environments an account is limited to. */
function accessText(u: UserInfo, envs: Environment[]): string {
  const ids = u.environments ?? [];
  if (ids.length === 0) return "All";
  return ids.map((id) => envs.find((e) => e.id.toUpperCase() === id.toUpperCase())?.name ?? id).join(", ");
}

function AccessDialog({ user, envs, onClose, onSave }: { user: UserInfo; envs: Environment[]; onClose: () => void; onSave: (v: string[]) => void }) {
  const [value, setValue] = useState<string[]>(user.environments ?? []);
  return (
    <Modal title={`What ${user.username} can see`} onClose={onClose}>
      <form
        className="form-stack"
        onSubmit={(e) => {
          e.preventDefault();
          onSave(value);
        }}
      >
        <p className="muted small-text">
          Tick the domains and tenants this account may see. Nothing ticked means everything. Paths into other environments stop at the
          border.
        </p>
        <EnvironmentPicker envs={envs} value={value} onChange={setValue} />
        <div className="row gap">
          <span className="spacer" />
          <button type="button" onClick={onClose}>
            Cancel
          </button>
          <button type="submit" className="primary">
            Save
          </button>
        </div>
      </form>
    </Modal>
  );
}

function PasswordField({ value, onChange, label }: { value: string; onChange: (v: string) => void; label: string }) {
  return (
    <label>
      {label}
      <input type="password" autoComplete="new-password" value={value} onChange={(e) => onChange(e.target.value)} minLength={MIN_PASSWORD} required />
      <span className={`small-text ${value && value.length < MIN_PASSWORD ? "warn-text" : "muted"}`}>At least {MIN_PASSWORD} characters.</span>
    </label>
  );
}

function CreateUserDialog({ roles, envs, onClose, onCreated }: { roles: RoleInfo[]; envs: Environment[]; onClose: () => void; onCreated: (u: UserInfo) => void }) {
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [role, setRole] = useState<Role>("viewer");
  const [environments, setEnvironments] = useState<string[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      onCreated(await api.createUser(username.trim(), password, role, limitable(role) ? environments : []));
    } catch (err) {
      setError(errorMessage(err));
      setBusy(false);
    }
  };

  return (
    <Modal title="New user" onClose={onClose}>
      <form className="form-stack" onSubmit={(e) => void submit(e)}>
        <label>
          Username
          <input value={username} onChange={(e) => setUsername(e.target.value)} required autoFocus autoComplete="off" />
        </label>
        <PasswordField label="Initial password" value={password} onChange={setPassword} />
        <fieldset className="role-choice">
          <legend>Role</legend>
          {roles.map((r) => (
            <label key={r.id} className="check role-option">
              <input type="radio" name="role" value={r.id} checked={role === r.id} onChange={() => setRole(r.id)} />
              <RoleBadge role={r.id} />
              <span className="muted small-text">{r.description}</span>
            </label>
          ))}
        </fieldset>
        {limitable(role) && envs.length > 0 && (
          <details className="advanced">
            <summary>Limit to some domains or tenants</summary>
            <EnvironmentPicker envs={envs} value={environments} onChange={setEnvironments} />
          </details>
        )}
        {error && (
          <p className="error" role="alert">
            {error}
          </p>
        )}
        <div className="row gap">
          <span className="spacer" />
          <button type="button" onClick={onClose}>
            Cancel
          </button>
          <button type="submit" className="primary" disabled={busy || !username.trim() || password.length < MIN_PASSWORD}>
            {busy ? "Creating…" : "Create user"}
          </button>
        </div>
      </form>
    </Modal>
  );
}

function ResetPasswordDialog({ user, onClose, onDone }: { user: UserInfo; onClose: () => void; onDone: () => void }) {
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    try {
      await api.updateUser(user.username, { password });
      onDone();
    } catch (err) {
      setError(errorMessage(err));
    }
  };
  return (
    <Modal title={`Reset password for ${user.username}`} onClose={onClose}>
      <form className="form-stack" onSubmit={(e) => void submit(e)}>
        <PasswordField label="New password" value={password} onChange={setPassword} />
        <p className="muted small-text">Their existing sessions are signed out. Share the new password over a secure channel.</p>
        {error && (
          <p className="error" role="alert">
            {error}
          </p>
        )}
        <div className="row gap">
          <span className="spacer" />
          <button type="button" onClick={onClose}>
            Cancel
          </button>
          <button type="submit" className="primary" disabled={password.length < MIN_PASSWORD}>
            Reset password
          </button>
        </div>
      </form>
    </Modal>
  );
}

export function UsersView() {
  const [confirm, confirmDialog] = useConfirm();
  const { notify, track } = useApp();
  const { username: self, reloadMe } = useSession();
  const [users, setUsers] = useState<UserInfo[] | null>(null);
  const [roles, setRoles] = useState<RoleInfo[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [creating, setCreating] = useState(false);
  const [resetting, setResetting] = useState<UserInfo | null>(null);
  const [expanded, setExpanded] = useState<string | null>(null);
  const [envs, setEnvs] = useState<Environment[]>([]);
  const [access, setAccess] = useState<UserInfo | null>(null);
  useEffect(() => {
    api.environments().then(setEnvs, () => setEnvs([]));
  }, []);

  const load = useCallback(() => {
    api.users().then(
      (r) => {
        setUsers(r.users);
        setRoles(r.roles);
        setError(null);
      },
      (e: unknown) => setError(errorMessage(e)),
    );
  }, []);
  useEffect(load, [load]);

  /** Applies a change; the server rejects demoting / disabling the last admin with a message. */
  const update = async (u: UserInfo, change: Parameters<typeof api.updateUser>[1], what: string) => {
    try {
      const next = await track(api.updateUser(u.username, change));
      setUsers((us) => us?.map((x) => (x.username === u.username ? next : x)) ?? null);
      notify(`${u.username}: ${what}.`);
      if (u.username === self) reloadMe();
    } catch (e) {
      notify(errorMessage(e), "error");
      load();
    }
  };

  const changeRole = async (u: UserInfo, role: Role) => {
    if (u.username === self) {
      const ok = await confirm({
        title: `Change your own role to ${ROLE_LABEL[role].toLowerCase()}?`,
        body: role === "admin" ? undefined : "You will lose access to this page, and someone else will have to change it back.",
        confirmLabel: "Change role",
        danger: role !== "admin",
      });
      if (!ok) return;
    }
    await update(u, { role }, `role set to ${ROLE_LABEL[role].toLowerCase()}`);
  };

  const remove = async (u: UserInfo) => {
    if (!(await confirm({ title: `Delete user ${u.username}?`, body: "The account is removed and its API tokens stop working. The audit log keeps its history.", confirmLabel: "Delete user", danger: true }))) return;
    try {
      await track(api.deleteUser(u.username));
      setUsers((us) => us?.filter((x) => x.username !== u.username) ?? null);
    } catch (e) {
      notify(errorMessage(e), "error");
    }
  };

  const revoke = async (u: UserInfo, t: ApiTokenInfo) => {
    if (!(await confirm({ title: `Revoke ${u.username}'s token “${t.name}”?`, body: "Scripts using it stop working immediately.", confirmLabel: "Revoke", danger: true }))) return;
    try {
      await track(api.revokeUserToken(u.username, t.id));
      load();
    } catch (e) {
      notify(errorMessage(e), "error");
    }
  };

  const resetMfa = async (u: UserInfo) => {
    if (!(await confirm({ title: `Turn off two-factor sign-in for ${u.username}?`, body: "Their sessions end; they can set it up again at their next sign-in.", confirmLabel: "Turn off", danger: true }))) return;
    try {
      await api.resetUserMfa(u.username);
      setUsers((us) => (us ?? []).map((x) => (x.username === u.username ? { ...x, mfa: false } : x)));
      notify(`Two-factor sign-in reset for ${u.username}.`);
    } catch (e) {
      notify(errorMessage(e), "error");
    }
  };

  return (
    <div className="view-page">
      <header className="view-head">
        <div>
          <h1>Users</h1>
          <p className="muted">
            Accounts and roles. Personal API tokens are in the account menu (<a href={routeHref("account")}>Account &amp; API tokens</a>); you
            can revoke anyone&apos;s here. Every change is recorded in the audit log. SSO accounts are created on first
            sign-in; their role is set again from the identity provider each time they sign in, and they have no password.
          </p>
        </div>
        <button type="button" className="primary" onClick={() => setCreating(true)} disabled={roles.length === 0}>
          New user
        </button>
      </header>

      {roles.length > 0 && (
        <div className="role-cards">
          {roles.map((r) => (
            <div key={r.id} className="stat">
              <RoleBadge role={r.id} />
              <span className="small-text">{r.description}</span>
            </div>
          ))}
        </div>
      )}

      {error && <p className="error">{error}</p>}
      {!users && !error && <p className="muted">Loading users…</p>}
      {users && (
        <div className="table-card">
          <table className="data-table users-table">
            <thead>
              <tr>
                <th>User</th>
                <th>Role</th>
                <th>Can see</th>
                <th>Status</th>
                <th>Last sign-in</th>
                <th>Created</th>
                <th>Tokens</th>
                <th>
                  <span className="sr-only">Actions</span>
                </th>
              </tr>
            </thead>
            <tbody>
              {users.map((u) => (
                <UserRow
                  key={u.username}
                  u={u}
                  envs={envs}
                  onAccess={() => setAccess(u)}
                  self={u.username === self}
                  expanded={expanded === u.username}
                  onToggleTokens={() => setExpanded((x) => (x === u.username ? null : u.username))}
                  onRole={(role) => void changeRole(u, role)}
                  onToggleDisabled={() => void update(u, { disabled: !u.disabled }, u.disabled ? "enabled" : "disabled")}
                  onReset={() => setResetting(u)}
                  onResetMfa={() => void resetMfa(u)}
                  onDelete={() => void remove(u)}
                  onRevoke={(t) => void revoke(u, t)}
                />
              ))}
            </tbody>
          </table>
        </div>
      )}

      {creating && (
        <CreateUserDialog
          roles={roles}
          envs={envs}
          onClose={() => setCreating(false)}
          onCreated={(u) => {
            setCreating(false);
            setUsers((us) => [...(us ?? []), u]);
            notify(`User ${u.username} created as ${u.role}.`);
          }}
        />
      )}
      {access && (
        <AccessDialog
          user={access}
          envs={envs}
          onClose={() => setAccess(null)}
          onSave={(v) => {
            const u = access;
            setAccess(null);
            void update(u, { environments: v }, v.length ? `limited to ${v.length} environment${v.length === 1 ? "" : "s"}` : "can see everything");
          }}
        />
      )}
      {resetting && (
        <ResetPasswordDialog
          user={resetting}
          onClose={() => setResetting(null)}
          onDone={() => {
            notify(`Password for ${resetting.username} reset.`);
            setResetting(null);
          }}
        />
      )}
      {confirmDialog}
    </div>
  );
}

interface RowProps {
  u: UserInfo;
  envs: Environment[];
  onAccess: () => void;
  self: boolean;
  expanded: boolean;
  onToggleTokens: () => void;
  onRole: (r: Role) => void;
  onToggleDisabled: () => void;
  onReset: () => void;
  onResetMfa: () => void;
  onDelete: () => void;
  onRevoke: (t: ApiTokenInfo) => void;
}

function UserRow({ u, envs, onAccess, self, expanded, onToggleTokens, onRole, onToggleDisabled, onReset, onResetMfa, onDelete, onRevoke }: RowProps) {
  return (
    <>
      <tr className={u.disabled ? "row-disabled" : ""}>
        <td>
          <strong>{u.username}</strong> {self && <span className="tag">you</span>}{" "}
          {u.source === "oidc" ? (
            <span className="tag source-oidc" title="Signs in with single sign-on; role re-evaluated from the IdP on every sign-in">
              SSO
            </span>
          ) : (
            <span className="tag source-local" title="Local account (password)">
              local
            </span>
          )}
          {u.scim && (
            <span className="tag" title="Created and kept in sync by SCIM provisioning">
              SCIM
            </span>
          )}
        </td>
        <td>
          <select
            aria-label={`Role of ${u.username}`}
            value={u.role}
            onChange={(e) => {
              const r = e.target.value as Role;
              onRole(r);
            }}
          >
            {ROLES.map((r) => (
              <option key={r} value={r}>
                {ROLE_LABEL[r]}
              </option>
            ))}
          </select>
        </td>
        <td>
          {limitable(u.role) ? (
            <button type="button" className="link-btn" onClick={onAccess} title="Choose the domains and tenants this account may see">
              {accessText(u, envs)}
            </button>
          ) : (
            <span className="muted">All</span>
          )}
        </td>
        <td>
          <label className="toggle" title={self ? "You cannot disable your own account here" : undefined}>
            <input type="checkbox" checked={!u.disabled} onChange={onToggleDisabled} disabled={self} />
            {u.disabled ? <span className="tag off">disabled</span> : <span className="tag ok">enabled</span>}
          </label>
          {u.mfa && (
            <span className="tag small-tag" title="Two-factor sign-in is on">
              2FA
            </span>
          )}
        </td>
        <td className="nowrap">{u.last_login ? when(u.last_login) : <span className="muted">never</span>}</td>
        <td className="nowrap">{when(u.created_at)}</td>
        <td>
          {u.tokens.length === 0 ? (
            <span className="muted">0</span>
          ) : (
            <button type="button" className="link-btn" aria-expanded={expanded} onClick={onToggleTokens}>
              {u.tokens.length} token{u.tokens.length === 1 ? "" : "s"} {expanded ? "▾" : "▸"}
            </button>
          )}
        </td>
        <td className="row-actions">
          {u.source !== "oidc" && (
            <button type="button" className="small" onClick={onReset}>
              Reset password
            </button>
          )}
          {u.mfa && (
            <button type="button" className="small" onClick={onResetMfa} title="Turn off two-factor sign-in (lost device); the user can set it up again">
              Reset 2FA
            </button>
          )}
          <button type="button" className="small danger" onClick={onDelete} disabled={self} title={self ? "You cannot delete your own account" : undefined}>
            Delete
          </button>
        </td>
      </tr>
      {expanded && u.tokens.length > 0 && (
        <tr className="subrow">
          <td colSpan={8}>
            <TokenTable tokens={u.tokens} onRevoke={onRevoke} />
          </td>
        </tr>
      )}
    </>
  );
}
