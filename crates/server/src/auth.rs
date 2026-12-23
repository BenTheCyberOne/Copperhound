//! Multi-user authentication and role-based access control.
//!
//! * Users live in `<data>/users.json` with Argon2id password hashes.
//! * The built-in `admin` account is bootstrapped from
//!   `COPPERHOUND_ADMIN_PASSWORD` (authoritative when set), else from
//!   `<data>/admin_password`, else a generated password written there.
//! * Interactive logins get a session token with a sliding expiry and an
//!   absolute lifetime (`COPPERHOUND_SESSION_MAX_HOURS`, default 7 days).
//! * Personal API tokens (`cht_…`) are long-lived, optionally expiring, and
//!   stored only as SHA-256 hashes.
//! * Repeated failed logins lock the account for a while.
//! * Roles: `viewer` (read and analyse), `analyst` (also change data: marks,
//!   saved queries, zones, uploads, ingest), `admin` (also users, audit,
//!   settings). The role is resolved on every request, so changes apply at once.
//! * Accounts created by OpenID Connect sign-in (`source: "oidc"`, see
//!   `sso.rs`) have no password and are bound to the IdP's (issuer, subject).

use ahash::AHashMap;
use anyhow::{anyhow, bail, Context, Result};
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::Argon2;
use parking_lot::{Mutex, RwLock};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};

const SESSION_TTL: Duration = Duration::from_secs(12 * 3600);
/// Longest a session lasts however much it is used, in hours.
pub const SESSION_MAX_ENV: &str = "COPPERHOUND_SESSION_MAX_HOURS";
const SESSION_MAX_HOURS: u64 = 7 * 24;
const MAX_FAILURES: u32 = 5;
/// Failed attempts on one account from all addresses together before it is
/// locked for everyone. Far above [`MAX_FAILURES`], so that one client cannot
/// lock an account out for the others, while guessing from many addresses
/// stays bounded.
const MAX_FAILURES_ALL: u32 = 100;
/// Password hashes computed at once: each takes about 19 MiB.
const HASH_SLOTS: usize = 4;
const LOCKOUT: Duration = Duration::from_secs(5 * 60);
pub const MIN_PASSWORD_LEN: usize = 12;
pub const ADMIN_USER: &str = "admin";
const TOKEN_PREFIX: &str = "cht_";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    /// Upload-only (collector service accounts): upload files, start an
    /// ingest and follow its jobs; no access to the graph or analysis. Lowest
    /// rank, so every rank check excludes it; its few routes are allowed in
    /// [`crate::api::uploader_may`].
    Uploader,
    Viewer,
    Analyst,
    Admin,
}

impl Role {
    pub fn parse(s: &str) -> Option<Role> {
        match s.to_ascii_lowercase().as_str() {
            "uploader" => Some(Role::Uploader),
            "viewer" => Some(Role::Viewer),
            "analyst" => Some(Role::Analyst),
            "admin" => Some(Role::Admin),
            _ => None,
        }
    }
    pub fn as_str(self) -> &'static str {
        match self {
            Role::Uploader => "uploader",
            Role::Viewer => "viewer",
            Role::Analyst => "analyst",
            Role::Admin => "admin",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApiToken {
    pub id: String,
    pub name: String,
    /// SHA-256 of the full token, hex.
    pub hash: String,
    /// First characters of the token, for display.
    pub prefix: String,
    pub created_at: String,
    #[serde(default)]
    pub expires_at: Option<String>,
    #[serde(default)]
    pub last_used: Option<String>,
}

/// Where an account comes from.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum UserSource {
    /// Created by an admin (or the built-in admin); signs in with a password.
    #[default]
    Local,
    /// Created just-in-time by OpenID Connect sign-in; has no password.
    Oidc,
}

impl UserSource {
    fn is_local(&self) -> bool {
        *self == UserSource::Local
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct User {
    pub username: String,
    pub role: Role,
    pub password_hash: String,
    pub created_at: String,
    #[serde(default)]
    pub disabled: bool,
    #[serde(default)]
    pub last_login: Option<String>,
    #[serde(default)]
    pub tokens: Vec<ApiToken>,
    #[serde(default, skip_serializing_if = "UserSource::is_local")]
    pub source: UserSource,
    /// OIDC issuer and subject the account is bound to (`source: oidc` only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oidc_issuer: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oidc_subject: Option<String>,
    /// Two-factor sign-in (TOTP); pending until confirmed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mfa: Option<crate::mfa::Mfa>,
    /// Viewers and analysts only: the AD domains / Entra tenants (object ids)
    /// the account may see. Empty: all of them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub environments: Vec<String>,
    /// Provisioned over SCIM: the resource id (see `crate::scim`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scim_id: Option<String>,
    /// SCIM `externalId` (the identity provider's id).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    /// The name is an e-mail address the identity provider did not vouch for:
    /// SCIM does not adopt the account by it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub unverified_name: bool,
}

impl User {
    pub fn mfa_enabled(&self) -> bool {
        self.mfa.as_ref().is_some_and(|m| m.enabled)
    }

    /// The caller this account authenticates as.
    pub fn principal(&self, via_token: bool) -> Principal {
        let scoped = matches!(self.role, Role::Viewer | Role::Analyst) && !self.environments.is_empty();
        Principal {
            username: self.username.clone(),
            role: self.role,
            via_token,
            envs: scoped.then(|| self.environments.clone().into()),
        }
    }
}

/// Most environments one account can be limited to.
pub const MAX_ENVIRONMENTS: usize = 200;

/// Check and normalise an environment list (object ids, deduplicated,
/// upper-case, sorted) for an account with `role`.
pub fn normalize_environments(role: Role, envs: &[String]) -> Result<Vec<String>> {
    let mut out: Vec<String> = envs.iter().map(|e| e.trim().to_ascii_uppercase()).filter(|e| !e.is_empty()).collect();
    out.sort();
    out.dedup();
    if out.is_empty() {
        return Ok(out);
    }
    if !matches!(role, Role::Viewer | Role::Analyst) {
        bail!("only viewers and analysts can be limited to environments");
    }
    if out.len() > MAX_ENVIRONMENTS {
        bail!("at most {MAX_ENVIRONMENTS} environments per account");
    }
    if let Some(bad) = out.iter().find(|e| e.len() > 128 || !e.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.' || c == '_')) {
        bail!("not a domain SID or tenant id: {bad}");
    }
    Ok(out)
}

fn token_expired(t: &ApiToken, now: SystemTime) -> bool {
    t.expires_at.as_deref().and_then(|e| crate::rfc3339::parse_rfc3339(e).ok()).is_some_and(|e| e <= now)
}

/// The authenticated caller, attached to each request.
#[derive(Debug, Clone)]
pub struct Principal {
    pub username: String,
    pub role: Role,
    /// Authenticated with a personal API token rather than a session.
    pub via_token: bool,
    /// Limited to these environments (upper-case object ids, sorted); `None`:
    /// every environment.
    pub envs: Option<std::sync::Arc<[String]>>,
}

impl Principal {
    pub fn scoped(&self) -> bool {
        self.envs.is_some()
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum LoginError {
    Invalid,
    /// Locked out; seconds remaining.
    Locked(u64),
    /// Correct credentials, but password sign-in is disabled for this
    /// account by the single sign-on policy.
    PasswordDisabled,
    /// Password correct; the account needs its two-factor code.
    MfaRequired,
    /// Two-factor code (or recovery code) wrong or already used.
    MfaInvalid,
}

/// Why an OIDC sign-in could not be linked to an account.
#[derive(Debug, PartialEq, Eq)]
pub enum OidcLinkError {
    /// The linked account is disabled.
    Disabled(String),
    /// The username is taken by a local account or another IdP identity.
    Conflict(String),
    Other(String),
}

struct Session {
    user: String,
    /// Moves on with use, never past `started` + the absolute lifetime.
    expires: SystemTime,
    started: SystemTime,
}

pub struct Auth {
    path: PathBuf,
    users: RwLock<Vec<User>>,
    /// Held while `users.json` / `sessions.json` is written, snapshot included,
    /// so that the file always ends up with the latest state. Taken before
    /// `users` and `sessions`, never while holding them.
    users_file: Mutex<()>,
    sessions_file: Mutex<()>,
    /// By SHA-256 of the session token. Persisted (hashes only) so a standby
    /// that takes over keeps everyone signed in.
    sessions: Mutex<AHashMap<String, Session>>,
    session_max: Duration,
    /// Expiry extensions not yet written (see [`Auth::flush_sessions`]).
    sessions_dirty: std::sync::atomic::AtomicBool,
    failures: Mutex<AHashMap<String, (u32, Instant)>>,
    /// Hash verified when the username is unknown or has no password, so
    /// timing does not reveal it.
    dummy_hash: String,
}

pub fn random_hex(bytes: usize) -> String {
    let mut buf = vec![0u8; bytes];
    getrandom::getrandom(&mut buf).expect("OS random source");
    buf.iter().map(|b| format!("{b:02x}")).collect()
}

fn random_password() -> String {
    // 24 chars from an unambiguous alphabet.
    const ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";
    let mut buf = [0u8; 24];
    getrandom::getrandom(&mut buf).expect("OS random source");
    buf.iter().map(|b| ALPHABET[*b as usize % ALPHABET.len()] as char).collect()
}

/// The absolute session lifetime, from the value of [`SESSION_MAX_ENV`].
fn session_max(v: Option<&str>) -> Result<Duration> {
    let hours = match v.map(str::trim).filter(|v| !v.is_empty()) {
        None => SESSION_MAX_HOURS,
        Some(v) => v.parse().ok().filter(|h| (1..=8760).contains(h)).ok_or_else(|| anyhow!("{SESSION_MAX_ENV}: '{v}' is not a number of hours from 1 to 8760"))?,
    };
    Ok(Duration::from_secs(hours * 3600))
}

fn now_rfc3339() -> String {
    crate::rfc3339::format_rfc3339_seconds(SystemTime::now()).to_string()
}

pub fn hash_password(password: &str) -> Result<String> {
    let mut salt = [0u8; 16];
    getrandom::getrandom(&mut salt).map_err(|e| anyhow!("random: {e}"))?;
    let salt = SaltString::encode_b64(&salt).map_err(|e| anyhow!("salt: {e}"))?;
    Ok(Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map_err(|e| anyhow!("hashing password: {e}"))?
        .to_string())
}

/// Sign-ins being checked or waiting for it at once. Each holds a thread of
/// the pool that also answers searches and queries, so a flood is refused
/// instead of queued.
pub const LOGIN_QUEUE: usize = 64;
static LOGINS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(LOGIN_QUEUE);

/// A place in the sign-in queue, or 503 when it is full. Hold it until the
/// password is checked.
pub fn login_slot() -> Result<tokio::sync::SemaphorePermit<'static>, crate::api::ApiError> {
    LOGINS
        .try_acquire()
        .map_err(|_| crate::api::ApiError::new(axum::http::StatusCode::SERVICE_UNAVAILABLE, "too many sign-ins at once; try again in a moment"))
}

#[cfg(test)]
thread_local! {
    /// Passwords hashed on this thread to check them.
    static HASHED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

fn verify_password(hash: &str, password: &str) -> bool {
    // Bounded, so a burst of sign-in attempts cannot take memory without limit.
    static BUSY: (std::sync::Mutex<usize>, std::sync::Condvar) = (std::sync::Mutex::new(0), std::sync::Condvar::new());
    struct Slot;
    impl Drop for Slot {
        fn drop(&mut self) {
            *BUSY.0.lock().unwrap_or_else(|e| e.into_inner()) -= 1;
            BUSY.1.notify_one();
        }
    }
    let _slot = {
        let mut n = BUSY.0.lock().unwrap_or_else(|e| e.into_inner());
        while *n >= HASH_SLOTS {
            n = BUSY.1.wait(n).unwrap_or_else(|e| e.into_inner());
        }
        *n += 1;
        Slot
    };
    #[cfg(test)]
    HASHED.with(|n| n.set(n.get() + usize::from(!hash.is_empty())));
    PasswordHash::new(hash).is_ok_and(|h| Argon2::default().verify_password(password.as_bytes(), &h).is_ok())
}

/// A user name as written to the audit log: what was typed at sign-in can be
/// anything, so control characters are dropped and the length is bounded.
pub fn audit_name(u: &str) -> String {
    if valid_username(u) {
        return u.to_string();
    }
    u.chars().filter(|c| !c.is_control()).take(64).collect()
}

/// Equal byte strings, in time independent of where they differ.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

pub fn sha256_hex(s: &str) -> String {
    Sha256::digest(s.as_bytes()).iter().map(|b| format!("{b:02x}")).collect()
}

pub fn valid_username(u: &str) -> bool {
    (1..=64).contains(&u.len()) && u.chars().all(|c| c.is_ascii_alphanumeric() || "._-@".contains(c))
}

fn check_password_policy(p: &str) -> Result<()> {
    if p.chars().count() < MIN_PASSWORD_LEN {
        bail!("password must be at least {MIN_PASSWORD_LEN} characters");
    }
    Ok(())
}

impl Auth {
    /// Load users and bootstrap the admin account; returns the generated
    /// admin password when one was created.
    pub fn init(data_dir: &Path) -> Result<(Auth, Option<String>)> {
        let path = data_dir.join("users.json");
        let users: Vec<User> = match std::fs::read(&path) {
            Ok(b) => serde_json::from_slice(&b).with_context(|| format!("parsing {}", path.display()))?,
            Err(_) => Vec::new(),
        };
        let mut auth = Auth::from_users(path, users);
        auth.session_max = session_max(std::env::var(SESSION_MAX_ENV).ok().as_deref())?;
        auth.load_sessions();
        let env = std::env::var("COPPERHOUND_ADMIN_PASSWORD").ok().filter(|p| !p.is_empty());
        // A deleted `admin` stays deleted while there is another admin, unless
        // the break-glass switch says that nobody can sign in.
        let break_glass = crate::sso::break_glass_env();
        let has_admin = auth.users.read().iter().any(|u| u.username == ADMIN_USER || (u.role == Role::Admin && !u.disabled && !break_glass));
        let mut generated = None;
        if let Some(p) = env {
            // The environment is authoritative for the built-in admin.
            let needs = auth.users.read().iter().find(|u| u.username == ADMIN_USER).is_none_or(|u| !verify_password(&u.password_hash, &p));
            if needs {
                auth.upsert_admin(&p)?;
            }
        } else if !has_admin {
            let file = data_dir.join("admin_password");
            let p = match std::fs::read_to_string(&file).map(|s| s.trim().to_string()) {
                Ok(p) if !p.is_empty() => p,
                _ => {
                    let p = random_password();
                    crate::state::write_private(&file, p.as_bytes())?;
                    generated = Some(p.clone());
                    p
                }
            };
            auth.upsert_admin(&p)?;
        }
        Ok((auth, generated))
    }

    fn from_users(path: PathBuf, users: Vec<User>) -> Auth {
        Auth {
            path,
            users: RwLock::new(users),
            users_file: Mutex::new(()),
            sessions_file: Mutex::new(()),
            sessions: Mutex::new(AHashMap::new()),
            session_max: Duration::from_secs(SESSION_MAX_HOURS * 3600),
            sessions_dirty: std::sync::atomic::AtomicBool::new(false),
            failures: Mutex::new(AHashMap::new()),
            dummy_hash: hash_password("copperhound-timing-equaliser").unwrap_or_default(),
        }
    }

    /// In-memory auth with a single admin (tests).
    pub fn with_password(password: String) -> Auth {
        let a = Auth::from_users(PathBuf::new(), Vec::new());
        a.upsert_admin(&password).expect("hash");
        a
    }

    fn upsert_admin(&self, password: &str) -> Result<()> {
        let hash = hash_password(password)?;
        {
            let mut us = self.users.write();
            match us.iter_mut().find(|u| u.username == ADMIN_USER) {
                Some(u) => {
                    u.password_hash = hash;
                    u.role = Role::Admin;
                    u.disabled = false;
                }
                None => us.insert(
                    0,
                    User {
                        username: ADMIN_USER.into(),
                        role: Role::Admin,
                        password_hash: hash,
                        created_at: now_rfc3339(),
                        disabled: false,
                        last_login: None,
                        tokens: Vec::new(),
                        source: UserSource::Local,
                        oidc_issuer: None,
                        oidc_subject: None,
                        mfa: None,
                        environments: Vec::new(),
                        scim_id: None,
                        external_id: None,
                        display_name: None,
                        unverified_name: false,
                    },
                ),
            }
        }
        self.persist()
    }

    fn persist(&self) -> Result<()> {
        if self.path.as_os_str().is_empty() {
            return Ok(());
        }
        let _one = self.users_file.lock();
        let bytes = serde_json::to_vec_pretty(&*self.users.read())?;
        crate::state::write_private(&self.path, &bytes)
    }

    // ---------------------------------------------------------- sessions

    pub fn login(&self, username: &str, password: &str) -> Result<(String, Principal), LoginError> {
        self.login_with(username, password, None, None, |_| true)
    }

    /// Password login; `allowed` is consulted only after the password has
    /// been verified (so it never reveals whether an account exists) and can
    /// refuse the account by policy (single sign-on only).
    ///
    /// Failed attempts are counted per account and client address (`ip`), so
    /// that wrong guesses from one client do not lock the account for its
    /// owner; a much higher count over all addresses locks it for everyone.
    pub fn login_with(
        &self,
        username: &str,
        password: &str,
        otp: Option<&str>,
        ip: Option<&str>,
        allowed: impl Fn(&User) -> bool,
    ) -> Result<(String, Principal), LoginError> {
        // No account has such a name: refused before any hashing, counting or logging of it.
        if !valid_username(username) {
            return Err(LoginError::Invalid);
        }
        let name = username.to_ascii_lowercase();
        let all = format!("{name}\n*");
        let key = match ip {
            Some(ip) => format!("{name}\n{ip}"),
            None => name,
        };
        let locked = self.locked(&key, MAX_FAILURES).or_else(|| ip.and_then(|_| self.locked(&all, MAX_FAILURES_ALL)));
        if let Some(secs) = locked {
            return Err(LoginError::Locked(secs));
        }
        let fail = || {
            self.fail(&key);
            if ip.is_some() {
                self.fail(&all);
            }
        };
        let clear = || {
            let mut f = self.failures.lock();
            f.remove(&key);
            f.remove(&all);
        };
        let user = self.users.read().iter().find(|u| u.username.eq_ignore_ascii_case(username)).cloned();
        let ok = match &user {
            Some(u) if u.source == UserSource::Local => verify_password(&u.password_hash, password) && !u.disabled,
            // No account, or one without a password: as slow as a wrong password.
            _ => {
                let _ = verify_password(&self.dummy_hash, password);
                false
            }
        };
        if !ok {
            fail();
            return Err(LoginError::Invalid);
        }
        let user = user.expect("checked");
        if !allowed(&user) {
            clear();
            return Err(LoginError::PasswordDisabled);
        }
        if user.mfa_enabled() {
            let Some(code) = otp.map(str::trim).filter(|c| !c.is_empty()) else {
                return Err(LoginError::MfaRequired);
            };
            if !self.check_second_factor(&user.username, code) {
                fail();
                return Err(LoginError::MfaInvalid);
            }
        }
        clear();
        self.start_session(&user.username).ok_or(LoginError::Invalid)
    }

    /// Seconds left while `key` is locked out after repeated failures.
    fn locked(&self, key: &str, max: u32) -> Option<u64> {
        let now = Instant::now();
        let f = self.failures.lock();
        let &(n, last) = f.get(key)?;
        (n >= max && now.duration_since(last) < LOCKOUT).then(|| (LOCKOUT - now.duration_since(last)).as_secs().max(1))
    }

    /// Count a failed attempt for `key`.
    fn fail(&self, key: &str) {
        let now = Instant::now();
        let mut f = self.failures.lock();
        // Forget expired entries so guesses at random names cannot grow the map without bound.
        if f.len() > 10_000 {
            f.retain(|_, e| now.duration_since(e.1) < LOCKOUT);
        }
        let e = f.entry(key.to_string()).or_insert((0, now));
        if now.duration_since(e.1) >= LOCKOUT {
            e.0 = 0;
        }
        e.0 += 1;
        e.1 = now;
    }

    /// Accept a TOTP code (once per time step) or consume a recovery code.
    fn check_second_factor(&self, username: &str, code: &str) -> bool {
        let unix = SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
        let ok = {
            let mut us = self.users.write();
            let Some(m) = us.iter_mut().find(|u| u.username == username).and_then(|u| u.mfa.as_mut()).filter(|m| m.enabled) else {
                return false;
            };
            if let Some(step) = crate::mfa::verify(&m.secret, code, unix, m.last_step) {
                m.last_step = step;
                true
            } else {
                let h = crate::mfa::hash_recovery(code);
                match m.recovery.iter().position(|r| *r == h) {
                    Some(i) => {
                        m.recovery.remove(i);
                        true
                    }
                    None => false,
                }
            }
        };
        if ok {
            let _ = self.persist();
        }
        ok
    }

    /// `(enabled, setup pending, recovery codes left)`.
    pub fn mfa_status(&self, username: &str) -> Option<(bool, bool, usize)> {
        let us = self.users.read();
        let u = us.iter().find(|u| u.username == username)?;
        Some(match &u.mfa {
            Some(m) => (m.enabled, !m.enabled, m.recovery.len()),
            None => (false, false, 0),
        })
    }

    /// Start (or restart) enrolment: a new pending secret.
    pub fn mfa_setup(&self, username: &str) -> Result<String> {
        let secret = crate::mfa::new_secret();
        {
            let mut us = self.users.write();
            let u = us.iter_mut().find(|u| u.username == username).ok_or_else(|| anyhow!("no such user"))?;
            if u.source != UserSource::Local {
                bail!("single sign-on accounts use their identity provider's multi-factor authentication");
            }
            if u.mfa_enabled() {
                bail!("two-factor sign-in is already on; turn it off first");
            }
            u.mfa = Some(crate::mfa::Mfa { secret: secret.clone(), ..Default::default() });
        }
        self.persist()?;
        Ok(secret)
    }

    /// Confirm enrolment with a code; returns the recovery codes (shown once).
    pub fn mfa_enable(&self, username: &str, code: &str) -> Result<Vec<String>> {
        let unix = SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
        let plain = {
            let mut us = self.users.write();
            let u = us.iter_mut().find(|u| u.username == username).ok_or_else(|| anyhow!("no such user"))?;
            let m = u.mfa.as_mut().filter(|m| !m.enabled).ok_or_else(|| anyhow!("start the setup first"))?;
            let step = crate::mfa::verify(&m.secret, code, unix, 0).ok_or_else(|| anyhow!("that code is not valid; check the device clock"))?;
            let (plain, hashed) = crate::mfa::recovery_codes(crate::mfa::RECOVERY_CODES);
            m.enabled = true;
            m.last_step = step;
            m.recovery = hashed;
            plain
        };
        self.persist()?;
        Ok(plain)
    }

    /// Turn two-factor sign-in off after checking a current code (or a recovery code).
    /// Turn off two-factor sign-in with a current code. Wrong codes count
    /// toward a lockout like sign-in does (separately, so a held session
    /// cannot lock the account out of signing in).
    pub fn mfa_disable(&self, username: &str, code: &str) -> Result<()> {
        let key = format!("mfa-disable:{}", username.to_ascii_lowercase());
        if let Some(secs) = self.locked(&key, MAX_FAILURES) {
            bail!("too many wrong codes; try again in {secs} s");
        }
        if !self.check_second_factor(username, code) {
            self.fail(&key);
            bail!("that code is not valid");
        }
        self.failures.lock().remove(&key);
        self.mfa_reset(username)
    }

    /// Remove two-factor sign-in (admin reset, or after `mfa_disable`'s check).
    pub fn mfa_reset(&self, username: &str) -> Result<()> {
        {
            let mut us = self.users.write();
            let u = us.iter_mut().find(|u| u.username == username).ok_or_else(|| anyhow!("no such user"))?;
            u.mfa = None;
        }
        self.persist()
    }

    /// Open a session for an existing, enabled account (records the login).
    /// Used after password verification and after single sign-on.
    pub fn start_session(&self, username: &str) -> Option<(String, Principal)> {
        let now = SystemTime::now();
        let token = random_hex(32);
        let principal = {
            let mut us = self.users.write();
            let u = us.iter_mut().find(|u| u.username == username && !u.disabled)?;
            u.last_login = Some(now_rfc3339());
            // Added before the account can change, so that disabling, renaming
            // or deleting it finds this session too.
            let mut s = self.sessions.lock();
            s.retain(|_, x| x.expires > now);
            s.insert(sha256_hex(&token), Session { user: u.username.clone(), expires: now + SESSION_TTL.min(self.session_max), started: now });
            u.principal(false)
        };
        let _ = self.persist();
        self.persist_sessions();
        Some((token, principal))
    }

    /// Find or just-in-time create the account for an OIDC identity and set
    /// its role (re-evaluated on every sign-in; the IdP is authoritative).
    ///
    /// Accounts are matched by (issuer, subject), never by username alone, so
    /// an IdP user called `admin` cannot take over the local `admin`.
    pub fn upsert_oidc_user(&self, issuer: &str, subject: &str, username: &str, role: Role) -> Result<User, OidcLinkError> {
        self.upsert_sso_user(issuer, subject, username, role, true)
    }

    /// [`Self::upsert_oidc_user`]; `name_verified` is false when `username` is
    /// an e-mail address the identity provider does not vouch for. Such a name
    /// cannot claim an account provisioned for it.
    pub fn upsert_sso_user(&self, issuer: &str, subject: &str, username: &str, role: Role, name_verified: bool) -> Result<User, OidcLinkError> {
        let out = {
            let mut us = self.users.write();
            let linked = us.iter().position(|u| {
                u.source == UserSource::Oidc && u.oidc_issuer.as_deref() == Some(issuer) && u.oidc_subject.as_deref() == Some(subject)
            });
            match linked {
                Some(i) => {
                    let u = &mut us[i];
                    if u.disabled {
                        return Err(OidcLinkError::Disabled(u.username.clone()));
                    }
                    u.role = role;
                    if name_verified && u.username.eq_ignore_ascii_case(username) {
                        u.unverified_name = false;
                    }
                    u.clone()
                }
                None => {
                    if !valid_username(username) {
                        return Err(OidcLinkError::Other(format!("unusable username {username:?}")));
                    }
                    // An account provisioned over SCIM and not yet signed in is
                    // bound to the first single sign-on identity with its name.
                    if let Some(u) = us.iter_mut().find(|u| u.username.eq_ignore_ascii_case(username) && u.scim_id.is_some() && u.oidc_subject.is_none() && u.source == UserSource::Oidc) {
                        if u.disabled {
                            return Err(OidcLinkError::Disabled(u.username.clone()));
                        }
                        if !name_verified {
                            return Err(OidcLinkError::Conflict(format!(
                                "username {} is provisioned for an e-mail address the identity provider does not report as verified (email_verified)",
                                u.username
                            )));
                        }
                        u.oidc_issuer = Some(issuer.to_string());
                        u.oidc_subject = Some(subject.to_string());
                        u.role = role;
                        let out = u.clone();
                        drop(us);
                        self.persist().map_err(|e| OidcLinkError::Other(format!("{e:#}")))?;
                        return Ok(out);
                    }
                    if let Some(u) = us.iter().find(|u| u.username.eq_ignore_ascii_case(username)) {
                        let what = if u.source == UserSource::Local { "a local account" } else { "another single sign-on identity" };
                        return Err(OidcLinkError::Conflict(format!("username {} already belongs to {what}", u.username)));
                    }
                    let u = User {
                        username: username.to_string(),
                        role,
                        password_hash: String::new(),
                        created_at: now_rfc3339(),
                        disabled: false,
                        last_login: None,
                        tokens: Vec::new(),
                        source: UserSource::Oidc,
                        oidc_issuer: Some(issuer.to_string()),
                        oidc_subject: Some(subject.to_string()),
                        mfa: None,
                        environments: Vec::new(),
                        scim_id: None,
                        external_id: None,
                        display_name: None,
                        unverified_name: !name_verified,
                    };
                    us.push(u.clone());
                    u
                }
            }
        };
        self.persist().map_err(|e| OidcLinkError::Other(format!("{e:#}")))?;
        Ok(out)
    }

    /// Whether an enabled single sign-on account with the admin role has
    /// signed in at least once (proves SSO admin access works).
    pub fn sso_admin_has_signed_in(&self) -> bool {
        self.users
            .read()
            .iter()
            .any(|u| u.source == UserSource::Oidc && u.role == Role::Admin && !u.disabled && u.last_login.is_some())
    }

    /// Validate a session or API token and resolve the caller.
    pub fn check(&self, token: &str) -> Option<Principal> {
        if token.starts_with(TOKEN_PREFIX) {
            return self.check_api_token(token);
        }
        let key = sha256_hex(token);
        let username = {
            let mut s = self.sessions.lock();
            let now = SystemTime::now();
            match s.get_mut(&key) {
                Some(x) if x.expires > now => {
                    x.expires = (now + SESSION_TTL).min(x.started + self.session_max);
                    self.sessions_dirty.store(true, std::sync::atomic::Ordering::Relaxed);
                    x.user.clone()
                }
                Some(_) => {
                    s.remove(&key);
                    return None;
                }
                None => return None,
            }
        };
        let us = self.users.read();
        let u = us.iter().find(|u| u.username == username && !u.disabled)?;
        Some(u.principal(false))
    }

    fn check_api_token(&self, token: &str) -> Option<Principal> {
        let hash = sha256_hex(token);
        self.token_principal(|t| t.hash == hash)
    }

    /// Stored hash (the HMAC key of signed requests) of a usable token.
    pub fn token_hash_by_id(&self, id: &str) -> Option<String> {
        let now = SystemTime::now();
        let us = self.users.read();
        us.iter().filter(|u| !u.disabled).flat_map(|u| u.tokens.iter()).find(|t| t.id == id).filter(|t| !token_expired(t, now)).map(|t| t.hash.clone())
    }

    /// Principal of the token with this id (records its use).
    pub fn token_principal_by_id(&self, id: &str) -> Option<Principal> {
        self.token_principal(|t| t.id == id)
    }

    fn token_principal(&self, pick: impl Fn(&ApiToken) -> bool) -> Option<Principal> {
        let now = SystemTime::now();
        let mut dirty = false;
        let found = {
            let mut us = self.users.write();
            let mut found = None;
            for u in us.iter_mut().filter(|u| !u.disabled) {
                if let Some(t) = u.tokens.iter_mut().find(|t| pick(t)) {
                    if token_expired(t, now) {
                        return None;
                    }
                    let stale = t
                        .last_used
                        .as_deref()
                        .and_then(|l| crate::rfc3339::parse_rfc3339(l).ok())
                        .is_none_or(|l| now.duration_since(l).unwrap_or_default() > Duration::from_secs(600));
                    if stale {
                        t.last_used = Some(now_rfc3339());
                        dirty = true;
                    }
                    found = Some(u.principal(true));
                    break;
                }
            }
            found
        };
        if dirty {
            let _ = self.persist();
        }
        found
    }

    pub fn logout(&self, token: &str) {
        self.sessions.lock().remove(&sha256_hex(token));
        self.persist_sessions();
    }

    pub fn drop_sessions_of(&self, username: &str) {
        self.sessions.lock().retain(|_, x| x.user != username);
        self.persist_sessions();
    }

    fn sessions_path(&self) -> Option<PathBuf> {
        (!self.path.as_os_str().is_empty()).then(|| self.path.with_file_name("sessions.json"))
    }

    fn load_sessions(&self) {
        let Some(p) = self.sessions_path() else { return };
        // `[user, expires, started]` (unix seconds); up to 1.0.2 without `started`.
        let stored: std::collections::BTreeMap<String, Vec<serde_json::Value>> = crate::state::load_json(&p);
        let now = SystemTime::now();
        let time = |v: Option<&serde_json::Value>| v.and_then(|v| v.as_u64()).and_then(|t| SystemTime::UNIX_EPOCH.checked_add(Duration::from_secs(t)));
        let mut s = self.sessions.lock();
        for (hash, v) in stored {
            let (Some(user), Some(expires)) = (v.first().and_then(|u| u.as_str()), time(v.get(1))) else { continue };
            // Unknown start: the last use is the best guess.
            let started = time(v.get(2)).or_else(|| expires.checked_sub(SESSION_TTL)).unwrap_or(now).min(now);
            let expires = expires.min(started + self.session_max);
            if expires > now {
                s.insert(hash, Session { user: user.to_string(), expires, started });
            }
        }
    }

    /// Write the session table (token hashes, users, expiry, start).
    pub fn persist_sessions(&self) {
        let Some(p) = self.sessions_path() else { return };
        let _one = self.sessions_file.lock();
        self.sessions_dirty.store(false, std::sync::atomic::Ordering::Relaxed);
        let now = SystemTime::now();
        let secs = |t: SystemTime| t.duration_since(SystemTime::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
        let out: std::collections::BTreeMap<String, (String, u64, u64)> = self
            .sessions
            .lock()
            .iter()
            .filter(|(_, x)| x.expires > now)
            .map(|(h, x)| (h.clone(), (x.user.clone(), secs(x.expires), secs(x.started))))
            .collect();
        let res = serde_json::to_vec(&out).map_err(anyhow::Error::from).and_then(|b| crate::state::write_private(&p, &b));
        if let Err(e) = res {
            tracing::warn!("saving sessions: {e:#}");
        }
    }

    /// Persist expiry extensions made since the last write.
    pub fn flush_sessions(&self) {
        if self.sessions_dirty.load(std::sync::atomic::Ordering::Relaxed) {
            self.persist_sessions();
        }
    }

    /// Revoke the sessions of the SSO account linked to `(issuer, subject)`, if any.
    pub fn drop_sessions_of_identity(&self, issuer: &str, subject: &str) {
        let user = self.users.read().iter().find(|u| {
            u.source == UserSource::Oidc && u.oidc_issuer.as_deref() == Some(issuer) && u.oidc_subject.as_deref() == Some(subject)
        }).map(|u| u.username.clone());
        if let Some(u) = user {
            self.drop_sessions_of(&u);
        }
    }

    // ------------------------------------------------------- management

    pub fn list(&self) -> Vec<User> {
        self.users.read().clone()
    }

    pub fn get(&self, username: &str) -> Option<User> {
        self.users.read().iter().find(|u| u.username == username).cloned()
    }

    /// Whether an account has this name in any letter case, as SCIM matches them.
    pub fn exists(&self, username: &str) -> bool {
        self.users.read().iter().any(|u| u.username.eq_ignore_ascii_case(username))
    }

    fn enabled_admins_except(us: &[User], name: &str) -> usize {
        us.iter().filter(|u| u.role == Role::Admin && !u.disabled && u.username != name).count()
    }

    pub fn create(&self, username: &str, password: &str, role: Role) -> Result<User> {
        self.create_scoped(username, password, role, &[])
    }

    pub fn create_scoped(&self, username: &str, password: &str, role: Role, environments: &[String]) -> Result<User> {
        if !valid_username(username) {
            bail!("usernames are 1-64 characters: letters, digits and . _ - @");
        }
        let environments = normalize_environments(role, environments)?;
        check_password_policy(password)?;
        let hash = hash_password(password)?;
        let user = User {
            username: username.to_string(),
            role,
            password_hash: hash,
            created_at: now_rfc3339(),
            disabled: false,
            last_login: None,
            tokens: Vec::new(),
            source: UserSource::Local,
            oidc_issuer: None,
            oidc_subject: None,
            mfa: None,
            environments,
            scim_id: None,
            external_id: None,
            display_name: None,
            unverified_name: false,
        };
        {
            let mut us = self.users.write();
            if us.iter().any(|u| u.username.eq_ignore_ascii_case(username)) {
                bail!("user {username} already exists");
            }
            us.push(user.clone());
        }
        self.persist()?;
        Ok(user)
    }

    /// Change role, password or disabled state. Refuses to leave the server
    /// without an enabled admin.
    pub fn update(&self, username: &str, role: Option<Role>, password: Option<&str>, disabled: Option<bool>) -> Result<User> {
        self.update_scoped(username, role, password, disabled, None)
    }

    /// [`Self::update`], also replacing the environment list when given.
    pub fn update_scoped(&self, username: &str, role: Option<Role>, password: Option<&str>, disabled: Option<bool>, environments: Option<&[String]>) -> Result<User> {
        if let Some(p) = password {
            check_password_policy(p)?;
        }
        let hash = password.map(hash_password).transpose()?;
        let out = {
            let mut us = self.users.write();
            let others = Self::enabled_admins_except(&us, username);
            let u = us.iter_mut().find(|u| u.username == username).ok_or_else(|| anyhow!("no such user"))?;
            if hash.is_some() && u.source == UserSource::Oidc {
                bail!("single sign-on accounts have no password; manage them at the identity provider");
            }
            let will_admin = role.unwrap_or(u.role) == Role::Admin && !disabled.unwrap_or(u.disabled);
            if others == 0 && !will_admin {
                bail!("at least one enabled admin must remain");
            }
            let new_role = role.unwrap_or(u.role);
            let envs = match environments {
                Some(e) => normalize_environments(new_role, e)?,
                // Admins and uploaders cannot be limited: a role change drops the list.
                None if !matches!(new_role, Role::Viewer | Role::Analyst) => Vec::new(),
                None => u.environments.clone(),
            };
            u.role = new_role;
            u.environments = envs;
            if let Some(h) = hash {
                u.password_hash = h;
            }
            if let Some(d) = disabled {
                u.disabled = d;
            }
            u.clone()
        };
        if password.is_some() || out.disabled {
            self.drop_sessions_of(username);
        }
        self.persist()?;
        if password.is_some() {
            self.forget_first_password(username);
        }
        Ok(out)
    }

    // ------------------------------------------------------------ SCIM

    /// Accounts SCIM manages.
    pub fn scim_users(&self) -> Vec<User> {
        self.users.read().iter().filter(|u| u.scim_id.is_some()).cloned().collect()
    }

    pub fn scim_user(&self, id: &str) -> Option<User> {
        self.users.read().iter().find(|u| u.scim_id.as_deref() == Some(id)).cloned()
    }

    /// Provision an account. A single sign-on account of the same name that
    /// SCIM does not manage yet is adopted; any other account of that name is
    /// a conflict (`Err(None)`).
    pub fn scim_create(&self, username: &str, external_id: Option<&str>, display_name: Option<&str>, active: bool, role: Role) -> Result<User, Option<String>> {
        if !valid_username(username) {
            return Err(Some(format!("unusable userName {username:?}")));
        }
        let out = {
            let mut us = self.users.write();
            if let Some(u) = us.iter_mut().find(|u| u.username.eq_ignore_ascii_case(username)) {
                if u.scim_id.is_some() || u.source != UserSource::Oidc || u.unverified_name {
                    return Err(None);
                }
                u.scim_id = Some(random_hex(16));
                u.external_id = external_id.map(str::to_string);
                u.display_name = display_name.map(str::to_string);
                u.disabled = !active;
                u.clone()
            } else {
                let u = User {
                    username: username.to_string(),
                    role,
                    password_hash: String::new(),
                    created_at: now_rfc3339(),
                    disabled: !active,
                    last_login: None,
                    tokens: Vec::new(),
                    source: UserSource::Oidc,
                    oidc_issuer: None,
                    oidc_subject: None,
                    mfa: None,
                    environments: Vec::new(),
                    scim_id: Some(random_hex(16)),
                    external_id: external_id.map(str::to_string),
                    display_name: display_name.map(str::to_string),
                    unverified_name: false,
                };
                us.push(u.clone());
                u
            }
        };
        if out.disabled {
            self.drop_sessions_of(&out.username);
        }
        self.persist().map_err(|e| Some(format!("{e:#}")))?;
        Ok(out)
    }

    /// Change a SCIM account: `f` edits a copy, which replaces the account if
    /// `f` accepts it, it keeps an enabled admin and its new name is free;
    /// otherwise nothing changes.
    pub fn scim_update<E: From<String>>(&self, id: &str, f: impl FnOnce(&mut User) -> Result<(), E>) -> Result<User, E> {
        let (out, old_name) = {
            let mut us = self.users.write();
            let i = us.iter().position(|u| u.scim_id.as_deref() == Some(id)).ok_or_else(|| "no such user".to_string())?;
            let old = us[i].clone();
            let mut u = old.clone();
            f(&mut u)?;
            if !valid_username(&u.username) {
                return Err(format!("unusable userName {:?}", u.username).into());
            }
            if !u.username.eq_ignore_ascii_case(&old.username) && us.iter().any(|x| x.username.eq_ignore_ascii_case(&u.username)) {
                return Err(format!("userName {} is taken", u.username).into());
            }
            let still_admin = u.role == Role::Admin && !u.disabled;
            if old.role == Role::Admin && !old.disabled && !still_admin && Self::enabled_admins_except(&us, &old.username) == 0 {
                return Err("at least one enabled admin must remain".to_string().into());
            }
            if !matches!(u.role, Role::Viewer | Role::Analyst) {
                u.environments.clear();
            }
            us[i] = u.clone();
            (u, old.username)
        };
        if out.disabled || out.username != old_name {
            self.drop_sessions_of(&old_name);
        }
        self.persist().map_err(|e| format!("{e:#}"))?;
        Ok(out)
    }

    pub fn scim_delete(&self, id: &str) -> Result<(), String> {
        let name = self.scim_user(id).ok_or_else(|| "no such user".to_string())?.username;
        self.delete(&name).map_err(|e| format!("{e:#}"))
    }

    pub fn delete(&self, username: &str) -> Result<()> {
        {
            let mut us = self.users.write();
            let idx = us.iter().position(|u| u.username == username).ok_or_else(|| anyhow!("no such user"))?;
            if Self::enabled_admins_except(&us, username) == 0 {
                bail!("at least one enabled admin must remain");
            }
            us.remove(idx);
        }
        self.drop_sessions_of(username);
        self.persist()?;
        self.forget_first_password(username);
        Ok(())
    }

    /// Remove `<data>/admin_password` once the built-in admin's password is
    /// changed or the account is gone.
    fn forget_first_password(&self, username: &str) {
        if username == ADMIN_USER && !self.path.as_os_str().is_empty() {
            let _ = std::fs::remove_file(self.path.with_file_name("admin_password"));
        }
    }

    pub fn change_own_password(&self, username: &str, current: &str, new: &str) -> Result<()> {
        let u = self.get(username).ok_or_else(|| anyhow!("no such user"))?;
        if u.source == UserSource::Oidc {
            bail!("single sign-on accounts have no password; change it at the identity provider");
        }
        if !verify_password(&u.password_hash, current) {
            bail!("current password is incorrect");
        }
        self.update(username, None, Some(new), None)?;
        Ok(())
    }

    // ------------------------------------------------------- API tokens

    /// Returns the stored record and the plaintext token (shown once).
    pub fn create_token(&self, username: &str, name: &str, expires_days: Option<u64>) -> Result<(ApiToken, String)> {
        let name = name.trim();
        if name.is_empty() || name.len() > 100 {
            bail!("token name must be 1-100 characters");
        }
        let plain = format!("{TOKEN_PREFIX}{}", random_hex(24));
        let rec = ApiToken {
            id: random_hex(8),
            name: name.to_string(),
            hash: sha256_hex(&plain),
            prefix: plain[..12].to_string(),
            created_at: now_rfc3339(),
            expires_at: expires_days.map(|d| {
                crate::rfc3339::format_rfc3339_seconds(SystemTime::now() + Duration::from_secs(d * 86_400)).to_string()
            }),
            last_used: None,
        };
        {
            let mut us = self.users.write();
            let u = us.iter_mut().find(|u| u.username == username).ok_or_else(|| anyhow!("no such user"))?;
            if u.tokens.len() >= 50 {
                bail!("a user can hold at most 50 API tokens");
            }
            u.tokens.push(rec.clone());
        }
        self.persist()?;
        Ok((rec, plain))
    }

    pub fn delete_token(&self, username: &str, id: &str) -> Result<bool> {
        let removed = {
            let mut us = self.users.write();
            let u = us.iter_mut().find(|u| u.username == username).ok_or_else(|| anyhow!("no such user"))?;
            let before = u.tokens.len();
            u.tokens.retain(|t| t.id != id);
            before != u.tokens.len()
        };
        if removed {
            self.persist()?;
        }
        Ok(removed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn login_check_logout() {
        let a = Auth::with_password("s3cret-password".into());
        assert_eq!(a.login("admin", "wrong").unwrap_err(), LoginError::Invalid);
        assert!(a.login("root", "s3cret-password").is_err());
        let (t, p) = a.login("admin", "s3cret-password").unwrap();
        assert_eq!(p.role, Role::Admin);
        assert!(a.check(&t).is_some());
        a.logout(&t);
        assert!(a.check(&t).is_none());
    }

    fn temp_dir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("ch-auth-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    /// Whatever changes at the same time, the files end up with what is in
    /// memory: no change is lost and nothing removed comes back.
    #[test]
    fn concurrent_changes_all_reach_the_disk() {
        let d = temp_dir("persist");
        let a = Auth::from_users(d.join("users.json"), Vec::new());
        a.upsert_admin("s3cret-password").unwrap();
        for i in 0..8 {
            a.upsert_oidc_user("https://idp", &format!("s{i}"), &format!("u{i}"), Role::Viewer).unwrap();
        }
        for round in 0..15 {
            let start = std::sync::Barrier::new(8);
            let ready: Vec<_> = (0..8)
                .map(|i| {
                    let u = format!("u{i}");
                    let (rec, _) = a.create_token(&u, "t", None).unwrap();
                    let (gone, _) = a.start_session(&u).unwrap();
                    (i, u, rec, gone)
                })
                .collect();
            std::thread::scope(|sc| {
                for (i, u, rec, gone) in ready {
                    let (a, start) = (&a, &start);
                    sc.spawn(move || {
                        start.wait();
                        match (i + round) % 4 {
                            0 => assert!(a.delete_token(&u, &rec.id).unwrap()),
                            1 => drop(a.update(&u, None, None, Some(true)).unwrap()),
                            2 => a.logout(&gone),
                            _ => drop(a.start_session(&u).unwrap()),
                        }
                    });
                }
            });
            let users: Vec<User> = serde_json::from_slice(&std::fs::read(d.join("users.json")).unwrap()).unwrap();
            assert_eq!(serde_json::to_value(&users).unwrap(), serde_json::to_value(a.list()).unwrap(), "round {round}");
            let b = Auth::from_users(d.join("users.json"), users);
            b.load_sessions();
            let hashes = |x: &Auth| x.sessions.lock().keys().cloned().collect::<std::collections::BTreeSet<_>>();
            assert_eq!(hashes(&b), hashes(&a), "round {round}");
            for i in 0..8 {
                a.update(&format!("u{i}"), None, None, Some(false)).unwrap();
            }
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn sessions_end_after_their_absolute_lifetime() {
        let hours = |h: u64| Duration::from_secs(h * 3600);
        assert_eq!(session_max(None).unwrap(), hours(168));
        assert_eq!(session_max(Some(" 24 ")).unwrap(), hours(24));
        for bad in ["0", "-1", "week", "9000"] {
            assert!(session_max(Some(bad)).is_err(), "{bad}");
        }
        let d = temp_dir("lifetime");
        let mut a = Auth::from_users(d.join("users.json"), Vec::new());
        a.upsert_admin("s3cret-password").unwrap();
        let (t, _) = a.login("admin", "s3cret-password").unwrap();
        // In use all the time, for almost the whole lifetime: it slides, but not past the end.
        let started = SystemTime::now() - hours(167);
        a.sessions.lock().values_mut().for_each(|x| x.started = started);
        assert!(a.check(&t).is_some());
        assert_eq!(a.sessions.lock().values().next().unwrap().expires, started + hours(168));
        // The start survives a restart, and a shorter setting applies to open sessions.
        a.persist_sessions();
        a.sessions.lock().clear();
        a.load_sessions();
        assert!(a.check(&t).is_some());
        a.session_max = hours(100);
        a.sessions.lock().clear();
        a.load_sessions();
        assert!(a.check(&t).is_none(), "older than the lifetime");
        // A table written by 1.0.2 has no start time.
        let now = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).unwrap().as_secs();
        let old = serde_json::json!({ sha256_hex("old"): ["admin", now + 11 * 3600], sha256_hex("gone"): ["admin", now - 5] });
        std::fs::write(d.join("sessions.json"), old.to_string()).unwrap();
        a.load_sessions();
        assert!(a.check("old").is_some() && a.check("gone").is_none());
        let _ = std::fs::remove_dir_all(&d);
    }

    /// One password hash per attempt, whether the account has a password,
    /// signs in elsewhere or does not exist.
    #[test]
    fn sign_in_takes_as_long_for_every_name() {
        let a = Auth::with_password("s3cret-password".into());
        a.upsert_oidc_user("https://idp", "1", "sso-user", Role::Viewer).unwrap();
        for name in ["admin", "sso-user", "nobody"] {
            HASHED.with(|n| n.set(0));
            assert_eq!(a.login(name, "wrong").unwrap_err(), LoginError::Invalid);
            assert_eq!(HASHED.with(|n| n.get()), 1, "{name}");
        }
    }

    /// Wrong guesses from one address lock that address out, not the owner
    /// signing in from another; many addresses together lock the account.
    #[test]
    fn lockout_is_per_client_address() {
        let a = Auth::with_password("s3cret-password".into());
        let from = |ip: &str, pw: &str| a.login_with("admin", pw, None, Some(ip), |_| true).map(|_| ());
        for _ in 0..MAX_FAILURES {
            assert_eq!(from("10.0.0.1", "wrong").unwrap_err(), LoginError::Invalid);
        }
        assert!(matches!(from("10.0.0.1", "s3cret-password").unwrap_err(), LoginError::Locked(_)));
        assert!(from("10.0.0.2", "s3cret-password").is_ok(), "another client is not locked out");
        // Guessing from many addresses is bounded for the account as a whole.
        for i in 0..MAX_FAILURES_ALL {
            let _ = from(&format!("10.1.{}.{}", i / 250, i % 250), "wrong");
        }
        assert!(matches!(from("10.0.0.3", "s3cret-password").unwrap_err(), LoginError::Locked(_)));
    }

    /// A name no account can have is refused without being hashed or counted.
    #[test]
    fn unusable_usernames_are_not_counted() {
        let a = Auth::with_password("s3cret-password".into());
        let long = "x".repeat(60_000);
        for name in [long.as_str(), "", "a b", "admin\n"] {
            assert_eq!(a.login_with(name, "pw", None, Some("10.0.0.1"), |_| true).unwrap_err(), LoginError::Invalid);
        }
        assert!(a.failures.lock().is_empty());
        assert_eq!(audit_name(&long).len(), 64);
        assert_eq!(audit_name("ad\nmin\u{1b}[0m"), "admin[0m");
        assert_eq!(audit_name("alice@corp"), "alice@corp");
    }

    #[test]
    fn mfa_disable_wrong_codes_lock_out() {
        use crate::mfa::{base32_decode, code_at, STEP_SECS};
        let a = Auth::with_password("s3cret-password".into());
        let secret = a.mfa_setup("admin").unwrap();
        let step = SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() / STEP_SECS;
        let recovery = a.mfa_enable("admin", &format!("{:06}", code_at(&base32_decode(&secret).unwrap(), step))).unwrap();
        for _ in 0..MAX_FAILURES {
            assert!(a.mfa_disable("admin", "000000").is_err());
        }
        let e = a.mfa_disable("admin", &recovery[0]).unwrap_err();
        assert!(e.to_string().contains("too many"), "{e}");
        assert!(a.mfa_status("admin").unwrap().0, "still enabled");
        // Sign-in has its own counter.
        assert!(a.login_with("admin", "s3cret-password", Some(&recovery[1]), None, |_| true).is_ok());
    }

    #[test]
    fn lockout_after_failures() {
        let a = Auth::with_password("s3cret-password".into());
        for _ in 0..MAX_FAILURES {
            assert_eq!(a.login("admin", "nope").unwrap_err(), LoginError::Invalid);
        }
        assert!(matches!(a.login("admin", "s3cret-password"), Err(LoginError::Locked(_))));
    }

    #[test]
    fn users_roles_tokens() {
        let a = Auth::with_password("s3cret-password".into());
        assert!(a.create("bob", "short", Role::Viewer).is_err());
        a.create("bob", "bob-long-password", Role::Viewer).unwrap();
        assert!(a.create("BOB", "bob-long-password", Role::Viewer).is_err());
        let (t, p) = a.login("bob", "bob-long-password").unwrap();
        assert_eq!(p.role, Role::Viewer);
        // Role changes apply to live sessions.
        a.update("bob", Some(Role::Analyst), None, None).unwrap();
        assert_eq!(a.check(&t).unwrap().role, Role::Analyst);
        // Disabling ends sessions.
        a.update("bob", None, None, Some(true)).unwrap();
        assert!(a.check(&t).is_none());
        a.update("bob", None, None, Some(false)).unwrap();
        // Last admin is protected.
        assert!(a.update("admin", Some(Role::Viewer), None, None).is_err());
        assert!(a.delete("admin").is_err());
        // API tokens.
        let (rec, plain) = a.create_token("bob", "ci", Some(30)).unwrap();
        assert!(plain.starts_with("cht_"));
        let p = a.check(&plain).unwrap();
        assert!(p.via_token && p.username == "bob");
        assert!(a.delete_token("bob", &rec.id).unwrap());
        assert!(a.check(&plain).is_none());
        a.delete("bob").unwrap();
    }

    #[test]
    fn oidc_accounts() {
        let a = Auth::with_password("s3cret-password".into());
        // Never links to a local account by name.
        assert!(matches!(a.upsert_oidc_user("https://idp", "sub-1", "admin", Role::Admin), Err(OidcLinkError::Conflict(_))));
        let u = a.upsert_oidc_user("https://idp", "sub-1", "alice@corp.example", Role::Viewer).unwrap();
        assert_eq!(u.source, UserSource::Oidc);
        // Same identity: role re-evaluated, username kept.
        let u = a.upsert_oidc_user("https://idp", "sub-1", "renamed", Role::Analyst).unwrap();
        assert_eq!((u.username.as_str(), u.role), ("alice@corp.example", Role::Analyst));
        // Different subject, same name: conflict.
        assert!(matches!(
            a.upsert_oidc_user("https://idp", "sub-2", "ALICE@corp.example", Role::Viewer),
            Err(OidcLinkError::Conflict(_))
        ));
        // No password sign-in, no password set.
        assert_eq!(a.login("alice@corp.example", "").unwrap_err(), LoginError::Invalid);
        assert!(a.update("alice@corp.example", None, Some("a-long-password"), None).is_err());
        assert!(!a.sso_admin_has_signed_in());
        a.upsert_oidc_user("https://idp", "sub-1", "x", Role::Admin).unwrap();
        a.start_session("alice@corp.example").unwrap();
        assert!(a.sso_admin_has_signed_in());
        a.update("alice@corp.example", None, None, Some(true)).unwrap();
        assert!(matches!(a.upsert_oidc_user("https://idp", "sub-1", "x", Role::Admin), Err(OidcLinkError::Disabled(_))));
        assert!(a.start_session("alice@corp.example").is_none());
        // Policy refusal only after a correct password.
        assert_eq!(a.login_with("admin", "wrong", None, None, |_| false).unwrap_err(), LoginError::Invalid);
        assert_eq!(a.login_with("admin", "s3cret-password", None, None, |_| false).unwrap_err(), LoginError::PasswordDisabled);
    }
}
