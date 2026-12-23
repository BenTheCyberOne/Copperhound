//! Collector clients (admin): registered SharpHound / AzureHound / LDAP
//! collection jobs that upload on a schedule.
//!
//! Registering a client creates an upload-only account (`collector-<name>`,
//! random password, never shown) with an API token, returned once together
//! with ready-to-run collection and upload commands. Each upload by that
//! account is recorded as a check-in; a client is `stale` when it has not
//! uploaded within twice its expected interval (`never` before the first).
//! Removing a client deletes its account and token.
//!
//! Stored in `<data>/collectors.json`.

use crate::api::{ApiError, St};
use crate::auth::{random_hex, Principal, Role};
use crate::state::{load_json, now_rfc3339, store_json, AppState};
use axum::extract::{Path, State};
use axum::http::HeaderMap;
use axum::{Extension, Json};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::time::SystemTime;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Collector {
    pub id: String,
    pub name: String,
    /// `sharphound`, `azurehound`, `bloodhound-python`, `ldap` or `agent`.
    pub kind: String,
    pub interval_hours: u32,
    pub username: String,
    pub token_id: String,
    pub created_at: String,
    pub created_by: String,
    #[serde(default)]
    pub last_upload_at: Option<String>,
    #[serde(default)]
    pub last_files: Vec<String>,
    #[serde(default)]
    pub uploads: u64,
    /// `agent` clients: counters of the last run.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_stats: Option<ch_ingest::agent::Stats>,
}

const KINDS: &[&str] = &["sharphound", "azurehound", "bloodhound-python", "ldap", "agent"];
static LOCK: Mutex<()> = Mutex::new(());

fn path(st: &AppState) -> std::path::PathBuf {
    st.data_dir.join("collectors.json")
}

fn load(st: &AppState) -> Vec<Collector> {
    load_json(&path(st))
}

/// `ok`, `stale` or `never`.
pub fn status(c: &Collector, now: SystemTime) -> &'static str {
    match c.last_upload_at.as_deref().and_then(|t| crate::rfc3339::parse_rfc3339_weak(t).ok()) {
        None => "never",
        Some(t) => {
            let age = now.duration_since(t).unwrap_or_default().as_secs();
            if age > 2 * 3600 * c.interval_hours as u64 {
                "stale"
            } else {
                "ok"
            }
        }
    }
}

fn json_of(c: &Collector, now: SystemTime) -> Value {
    let mut v = serde_json::to_value(c).unwrap_or_default();
    v["status"] = json!(status(c, now));
    v
}

/// Record an upload by `username` if it is a collector account.
pub fn record_upload(st: &AppState, username: &str, files: &[String]) {
    let _g = LOCK.lock();
    let mut all = load(st);
    let Some(c) = all.iter_mut().find(|c| c.username == username) else { return };
    c.last_upload_at = Some(now_rfc3339());
    c.last_files = files.iter().take(20).cloned().collect();
    c.uploads += 1;
    if let Err(e) = store_json(&path(st), &all) {
        tracing::warn!("saving collectors: {e:#}");
    }
}

/// Record the counters of an agent run by `username`.
pub fn record_agent_stats(st: &AppState, username: &str, stats: ch_ingest::agent::Stats) {
    let _g = LOCK.lock();
    let mut all = load(st);
    let Some(c) = all.iter_mut().find(|c| c.username == username) else { return };
    c.last_stats = Some(stats);
    if let Err(e) = store_json(&path(st), &all) {
        tracing::warn!("saving collectors: {e:#}");
    }
}

pub async fn list(State(st): St) -> Json<Value> {
    let now = SystemTime::now();
    Json(json!(load(&st).iter().map(|c| json_of(c, now)).collect::<Vec<_>>()))
}

#[derive(Deserialize)]
pub struct NewCollector {
    name: String,
    kind: String,
    #[serde(default = "default_interval")]
    interval_hours: u32,
}

fn default_interval() -> u32 {
    24
}

/// Called when a collection target is saved: `new` is the upload it writes,
/// `old` the one it wrote before, `others` those of the other targets.
/// Refuses a name another target already uses (each run would overwrite the
/// other's data), and moves the file along when the target is renamed, so
/// the old copy is not ingested for ever.
pub(crate) fn claim_file(st: &crate::state::AppState, old: Option<String>, new: &str, others: &[String]) -> Result<(), ApiError> {
    if old.as_deref() == Some(new) {
        return Ok(());
    }
    if others.iter().any(|o| o == new) {
        return Err(ApiError::bad(format!("another target already writes {new}; choose a name that differs in letters or digits")));
    }
    if let Some(old) = old.filter(|o| !others.contains(o)) {
        let dir = st.uploads_dir();
        match std::fs::rename(dir.join(&old), dir.join(new)) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => tracing::warn!("renaming {old} to {new}: {e}"),
            _ => {}
        }
    }
    Ok(())
}

fn slug(s: &str) -> String {
    let s: String = s.trim().to_ascii_lowercase().chars().map(|c| if c.is_ascii_alphanumeric() { c } else { '-' }).collect();
    s.split('-').filter(|p| !p.is_empty()).collect::<Vec<_>>().join("-").chars().take(40).collect()
}

/// `schtasks /SC … /MO …` for a repeat interval (MINUTE allows 1-1439,
/// HOURLY 1-23, DAILY 1-365).
fn schtasks_every(hours: u32) -> String {
    match hours.max(1) {
        h if h < 24 => format!("/SC HOURLY /MO {h}"),
        h if h % 24 == 0 => format!("/SC DAILY /MO {}", (h / 24).min(365)),
        h => format!("/SC MINUTE /MO {}", (h * 60).min(1439)),
    }
}

/// Crontab time fields for a repeat interval. Cron cannot express every
/// interval exactly; it then runs more often than asked, never less (a
/// collector counts as stale after twice its interval).
fn cron_every(hours: u32) -> String {
    match hours.max(1) {
        h if h < 24 => format!("0 */{h} * * *"),
        h if h / 24 == 1 => "0 2 * * *".to_string(),
        h => format!("0 2 */{} * *", (h / 24).min(31)),
    }
}

/// Collection + upload commands for a client: `setup` runs once (it stores
/// the upload token in a file only the task account can read), `script` on
/// every run, `schedule` registers it. `name` (the collector's slug) makes the
/// task, token file, script and output file names unique, so several
/// collectors can run on one host without overwriting each other.
pub fn commands(kind: &str, base: &str, token: &str, interval_hours: u32, name: &str) -> Value {
    // The scripts read the token from the file, so it is never part of a
    // script that gets copied around. A failed upload keeps the collected
    // file and fails the scheduled task.
    let upload_ps = format!(
        "curl.exe -sf -H \"Authorization: Bearer $token\" -F \"files=@$($f.FullName)\" {base}/api/v1/upload
if ($LASTEXITCODE) {{ throw \"upload failed (curl exit $LASTEXITCODE); kept $($f.FullName)\" }}
curl.exe -sf -X POST -H \"Authorization: Bearer $token\" {base}/api/v1/ingest
if ($LASTEXITCODE) {{ throw \"uploaded, but starting the ingest failed (curl exit $LASTEXITCODE)\" }}"
    );
    let upload_sh = |file: &str| {
        format!(
            "TOKEN=$(cat /opt/copperhound/upload-{name}.token)\ncurl -sf -H \"Authorization: Bearer $TOKEN\" -F 'files=@{file}' {base}/api/v1/upload\ncurl -sf -X POST -H \"Authorization: Bearer $TOKEN\" {base}/api/v1/ingest"
        )
    };
    let setup_ps = format!(
        r#"# Run once as administrator. Replace CORP\svc-collect with the account the task runs as.
$dir = 'C:\CopperHound'
New-Item -ItemType Directory -Force $dir | Out-Null
Set-Content -Path "$dir\upload-{name}.token" -Value '{token}' -NoNewline -Encoding ascii
icacls "$dir\upload-{name}.token" /inheritance:r /grant:r 'SYSTEM:R' 'Administrators:R' 'CORP\svc-collect:R' | Out-Null"#
    );
    let setup_sh = format!(
        "# Run once as root. Replace svc-collect with the account that runs the cron job.\nmkdir -p /opt/copperhound\n(umask 077; printf '%s' '{token}' > /opt/copperhound/upload-{name}.token)\nchown svc-collect /opt/copperhound/upload-{name}.token"
    );
    let script_sh = format!("collect-{name}.sh");
    // The agent sends its token over plain HTTP only when told to.
    let http = if crate::sso::plain_http(base) { " --allow-http" } else { "" };
    let cron = format!("# crontab -e (as svc-collect):\n{} /opt/copperhound/{script_sh}", cron_every(interval_hours));
    match kind {
        "agent" => json!({
            "script_name": "install-agent.ps1",
            "setup": "",
            "script": format!(
                r#"# Run as administrator on the agent host, with copperhound-agent.exe in C:\CopperHound.
# The task account (CORP\svc-agent here) needs local admin rights on the computers it polls.
$dir = 'C:\CopperHound'
New-Item -ItemType Directory -Force $dir | Out-Null
Set-Content -Path "$dir\agent-{name}.token" -Value '{token}' -NoNewline -Encoding ascii
icacls "$dir\agent-{name}.token" /inheritance:r /grant:r 'SYSTEM:R' 'Administrators:R' 'CORP\svc-agent:R' | Out-Null
& "$dir\copperhound-agent.exe" run --server {base}{http} --token-file "$dir\agent-{name}.token"
"#
            ),
            "schedule": format!(
                r#"schtasks /Create /TN CopperHound-Agent-{name} {} /RU CORP\svc-agent /RP * /TR "C:\CopperHound\copperhound-agent.exe run --server {base}{http} --token-file C:\CopperHound\agent-{name}.token""#,
                schtasks_every(interval_hours)
            ),
        }),
        "sharphound" => json!({
            "script_name": format!("collect-{name}.ps1"),
            "setup": setup_ps,
            "script": format!(
                "# Runs as the collection's domain account.\n$ErrorActionPreference = 'Stop'\n$out = 'C:\\CopperHound'\n$token = (Get-Content \"$out\\upload-{name}.token\" -Raw).Trim()\n& \"$out\\SharpHound.exe\" -c All --outputdirectory $out --zipfilename copperhound-{name}.zip\n$f = Get-ChildItem \"$out\\*copperhound-{name}.zip\" | Sort-Object LastWriteTime | Select-Object -Last 1\nif (-not $f) {{ throw 'SharpHound wrote no zip' }}\n{upload_ps}\nRemove-Item $f.FullName\n"
            ),
            "schedule": format!(
                "schtasks /Create /TN CopperHound-Collect-{name} {} /RU CORP\\svc-collect /RP * /TR \"powershell -NoProfile -ExecutionPolicy Bypass -File C:\\CopperHound\\collect-{name}.ps1\"",
                schtasks_every(interval_hours)
            ),
        }),
        "azurehound" => json!({
            "script_name": script_sh,
            "setup": setup_sh,
            "script": format!(
                "#!/bin/sh\nset -e\nazurehound list --tenant \"$TENANT_ID\" --app \"$APP_ID\" --secret \"$APP_SECRET\" -o /tmp/copperhound-azure-{name}.json\n{}\nrm -f /tmp/copperhound-azure-{name}.json\n",
                upload_sh(&format!("/tmp/copperhound-azure-{name}.json"))
            ),
            "schedule": cron,
        }),
        "bloodhound-python" => json!({
            "script_name": script_sh,
            "setup": setup_sh,
            "script": format!(
                "#!/bin/sh\nset -e\nmkdir -p /tmp/copperhound-{name}\ncd /tmp/copperhound-{name}\nbloodhound-python -c All -d \"$DOMAIN\" -u \"$USER\" -p \"$PASS\" -ns \"$DC_IP\" --zip\nf=$(ls -t /tmp/copperhound-{name}/*_bloodhound.zip | head -1)\n{}\nrm -f \"$f\"\n",
                upload_sh("$f")
            ),
            "schedule": cron,
        }),
        _ => json!({
            "script_name": script_sh,
            "setup": setup_sh,
            "script": format!(
                "#!/bin/sh\nset -e\nBASE='DC=corp,DC=local'; DC=dc01.corp.local\nldapsearch -LLL -o ldif-wrap=no -H ldap://$DC -Y GSSAPI -E pr=1000/noprompt -E '!1.2.840.113556.1.4.801=::MAMCAQc=' -b \"$BASE\" '(objectClass=*)' '*' nTSecurityDescriptor msDS-GroupMSAMembership msDS-AllowedToActOnBehalfOfOtherIdentity | gzip > /tmp/copperhound-{name}.ldif.gz\n{}\nrm -f /tmp/copperhound-{name}.ldif.gz\n",
                upload_sh(&format!("/tmp/copperhound-{name}.ldif.gz"))
            ),
            "schedule": cron,
        }),
    }
}

pub async fn create(State(st): St, Extension(who): Extension<Principal>, headers: HeaderMap, Json(r): Json<NewCollector>) -> Result<Json<Value>, ApiError> {
    let name = r.name.trim();
    let s = slug(name);
    if s.is_empty() || name.len() > 64 {
        return Err(ApiError::bad("name must be 1-64 characters with at least one letter or digit"));
    }
    if !KINDS.contains(&r.kind.as_str()) {
        return Err(ApiError::bad(format!("kind must be one of {}", KINDS.join(", "))));
    }
    if !(1..=24 * 31).contains(&r.interval_hours) {
        return Err(ApiError::bad("interval_hours must be 1-744"));
    }
    let username = format!("collector-{s}");
    let st2 = st.clone();
    let u2 = username.clone();
    let (token_rec, token) = tokio::task::spawn_blocking(move || -> Result<_, ApiError> {
        st2.auth.create(&u2, &random_hex(32), Role::Uploader).map_err(|e| ApiError::bad(format!("{e:#}")))?;
        st2.auth.create_token(&u2, "collector", None).map_err(|e| ApiError::bad(format!("{e:#}")))
    })
    .await
    .map_err(|e| ApiError::from(anyhow::anyhow!("task: {e}")))??;
    let token_rec_hash = token_rec.hash.clone();
    let c = Collector {
        id: random_hex(8),
        name: name.to_string(),
        kind: r.kind.clone(),
        interval_hours: r.interval_hours,
        username,
        token_id: token_rec.id,
        created_at: now_rfc3339(),
        created_by: who.username,
        last_upload_at: None,
        last_files: Vec::new(),
        uploads: 0,
        last_stats: None,
    };
    {
        let _g = LOCK.lock();
        let mut all = load(&st);
        all.push(c.clone());
        store_json(&path(&st), &all)?;
    }
    let base = st.sso.origin(&headers).unwrap_or_default();
    Ok(Json(json!({
        "collector": json_of(&c, SystemTime::now()),
        "token": token,
        "token_id": c.token_id,
        "bloodhound_key": token_rec_hash,
        "note": "store this token now; it is not shown again",
        "commands": commands(&c.kind, &base, &token, c.interval_hours, &s),
    })))
}

pub async fn delete(State(st): St, Path(id): Path<String>) -> Result<Json<Value>, ApiError> {
    let removed = {
        let _g = LOCK.lock();
        let mut all = load(&st);
        let Some(i) = all.iter().position(|c| c.id == id) else {
            return Err(ApiError::not_found("no such collector"));
        };
        let c = all.remove(i);
        store_json(&path(&st), &all)?;
        c
    };
    if st.auth.delete(&removed.username).is_ok() {
        crate::fixlist::remove(&st, &removed.username);
    }
    Ok(Json(json!({ "deleted": id, "account_removed": removed.username })))
}

#[cfg(test)]
mod tests {
    #[test]
    fn schtasks_intervals() {
        assert_eq!(super::schtasks_every(1), "/SC HOURLY /MO 1");
        assert_eq!(super::schtasks_every(23), "/SC HOURLY /MO 23");
        assert_eq!(super::schtasks_every(48), "/SC DAILY /MO 2");
        assert_eq!(super::schtasks_every(30), "/SC MINUTE /MO 1439", "no exact unit: the longest MINUTE interval");
    }

    #[test]
    fn cron_intervals() {
        assert_eq!(super::cron_every(6), "0 */6 * * *");
        assert_eq!(super::cron_every(24), "0 2 * * *");
        assert_eq!(super::cron_every(36), "0 2 * * *", "no exact cron: more often, never less");
        assert_eq!(super::cron_every(72), "0 2 */3 * *");
    }

    #[test]
    fn commands_follow_interval_and_keep_token_out_of_scripts() {
        let tok = "cht_secret";
        for kind in ["sharphound", "azurehound", "bloodhound-python", "ldap"] {
            let c = super::commands(kind, "https://ch", tok, 6, "corp-dc01");
            let (setup, script, sched) = (c["setup"].as_str().unwrap(), c["script"].as_str().unwrap(), c["schedule"].as_str().unwrap());
            assert!(setup.contains(tok) && !script.contains(tok) && !sched.contains(tok), "{kind}");
            assert!(sched.contains("HOURLY /MO 6") || sched.contains("0 */6 * * *"), "{kind}: {sched}");
        }
        let sh = super::commands("sharphound", "https://ch", tok, 6, "corp-dc01");
        let script = sh["script"].as_str().unwrap();
        assert!(sh["schedule"].as_str().unwrap().contains("/TN CopperHound-Collect-corp-dc01 "));
        // A failed upload stops before the zip is deleted.
        assert!(script.find("if ($LASTEXITCODE)").unwrap() < script.find("Remove-Item").unwrap(), "{script}");
    }

    /// The agent refuses a plain http:// server unless told otherwise.
    #[test]
    fn agent_commands_allow_plain_http_only_where_needed() {
        for (base, want) in [
            ("http://ch.corp.example", true),
            ("http://10.0.0.5:8090", true),
            ("https://ch.corp.example", false),
            ("http://localhost:8090", false),
            ("http://127.0.0.1:8090", false),
            ("http://[::1]:8090", false),
        ] {
            let c = super::commands("agent", base, "cht_a", 6, "corp");
            for part in ["script", "schedule"] {
                let t = c[part].as_str().unwrap();
                assert_eq!(t.contains(&format!("--server {base} --allow-http --token-file")), want, "{t}");
                assert_eq!(t.contains("--allow-http"), want, "{t}");
            }
        }
    }

    /// Two collectors on one host: no file is shared (a second setup would
    /// otherwise overwrite the first one's token).
    #[test]
    fn collectors_on_one_host_use_their_own_files() {
        for kind in ["agent", "sharphound", "azurehound", "bloodhound-python", "ldap"] {
            let a = super::commands(kind, "https://ch", "cht_a", 6, "corp");
            let b = super::commands(kind, "https://ch", "cht_b", 6, "child");
            let text = |c: &serde_json::Value| ["script_name", "setup", "script", "schedule"].map(|k| c[k].as_str().unwrap().to_string()).join("\n");
            let (ta, tb) = (text(&a), text(&b));
            assert!(!ta.contains("child") && tb.replace("child", "corp").replace("cht_b", "cht_a") == ta, "{kind}: only the name and token differ\n{ta}\n---\n{tb}");
            for (t, n) in [(&ta, "corp"), (&tb, "child")] {
                for word in ["upload.token", "agent.token", "collect.ps1", "collect.sh", "copperhound.zip", "copperhound.ldif", "copperhound-azure.json"] {
                    assert!(!t.contains(word), "{kind}/{n} shares {word}");
                }
            }
        }
    }
}
