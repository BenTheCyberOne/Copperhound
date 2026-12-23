//! `copperhound-agent`: session and local-group collection for CopperHound.

use anyhow::{bail, Context, Result};
use ch_agent::client::{Server, UploadResp};
use ch_agent::{collect, now_rfc3339, outbox, parse_target_file, Options, Target};
use clap::{Args, Parser, Subcommand};
use std::path::PathBuf;
use std::time::{Duration, Instant};

#[derive(Parser)]
#[command(name = "copperhound-agent", version, about = "Collects sessions and local group members for CopperHound")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Poll every target once (or every --every minutes) and upload.
    Run(RunArgs),
    /// Poll one computer and print what the agent can see there.
    Check {
        host: String,
        #[arg(long)]
        domain: Option<String>,
    },
    /// Print the targets the server hands out.
    Targets(ServerArgs),
}

#[derive(Args)]
struct ServerArgs {
    /// CopperHound URL, e.g. https://copperhound.corp.local:8090
    #[arg(long, env = "COPPERHOUND_URL")]
    server: Option<String>,
    /// File holding the collector token (cht_…). Without it, the token is
    /// read from the COPPERHOUND_TOKEN environment variable.
    #[arg(long, env = "COPPERHOUND_TOKEN_FILE")]
    token_file: Option<PathBuf>,
    /// Extra trusted CA certificate (PEM), for a self-signed server.
    #[arg(long)]
    ca_cert: Option<PathBuf>,
    /// Skip TLS certificate checks (testing only).
    #[arg(long)]
    insecure: bool,
    /// Accept an http:// server on another computer. Anyone on the way can
    /// then read the token and the results.
    #[arg(long, env = "COPPERHOUND_ALLOW_HTTP", value_parser = clap::builder::FalseyValueParser::new())]
    allow_http: bool,
}

#[derive(Args)]
struct RunArgs {
    #[command(flatten)]
    server: ServerArgs,
    /// Poll these computers instead of the server's list: one DNS name per
    /// line, optionally followed by the computer SID.
    #[arg(long)]
    targets: Option<PathBuf>,
    /// Parallel connections.
    #[arg(long, default_value_t = 32)]
    threads: usize,
    /// Keep a copy of each result here (the last 24 are kept). Results that
    /// could not be uploaded are sent by a later run.
    #[arg(long)]
    out: Option<PathBuf>,
    /// Do not upload (with --out: collect to disk only).
    #[arg(long)]
    no_upload: bool,
    /// Repeat every N minutes instead of exiting after one run.
    #[arg(long)]
    every: Option<u64>,
    /// Skip NetSessionEnum / NetWkstaUserEnum.
    #[arg(long)]
    no_sessions: bool,
    /// Skip local group enumeration.
    #[arg(long)]
    no_local_groups: bool,
    /// Skip reading the CA key storage provider on CA hosts.
    #[arg(long)]
    no_ca_keys: bool,
    /// Name reported to the server (default: this computer's name).
    #[arg(long)]
    name: Option<String>,
}

/// Waits before trying a failed request of a run again.
const RETRY: [Duration; 3] = [Duration::from_secs(5), Duration::from_secs(20), Duration::from_secs(60)];

fn server(a: &ServerArgs) -> Result<Server> {
    let Some(url) = a.server.as_deref() else { bail!("--server (or COPPERHOUND_URL) is required") };
    let token = match (a.token_file.as_deref(), std::env::var("COPPERHOUND_TOKEN")) {
        (Some(tf), _) => std::fs::read_to_string(tf).with_context(|| format!("reading {}", tf.display()))?,
        (None, Ok(t)) => t,
        (None, Err(_)) => bail!("--token-file (or COPPERHOUND_TOKEN_FILE, or the token itself in COPPERHOUND_TOKEN) is required"),
    };
    let ca = a.ca_cert.as_deref().map(std::fs::read).transpose().context("reading --ca-cert")?;
    Server::new(url, &token, ca.as_deref(), a.insecure, a.allow_http)
}

fn own_account() -> Option<String> {
    std::env::var("USERNAME").ok()
}

#[cfg(windows)]
fn probe() -> ch_agent::win::WinProbe {
    ch_agent::win::WinProbe::default()
}

#[cfg(not(windows))]
fn probe() -> NoProbe {
    NoProbe
}

/// Collection needs the Windows network APIs.
#[cfg(not(windows))]
struct NoProbe;

#[cfg(not(windows))]
impl ch_agent::Probe for NoProbe {
    fn reachable(&self, _: &str) -> bool {
        false
    }
    fn net_sessions(&self, _: &str) -> Result<Vec<ch_agent::RawSession>, ch_agent::CallError> {
        Err(ch_agent::CallError::Other(0, "only supported on Windows".into()))
    }
    fn logged_on(&self, _: &str) -> Result<Vec<ch_agent::RawLogon>, ch_agent::CallError> {
        Err(ch_agent::CallError::Other(0, "only supported on Windows".into()))
    }
    fn local_group(&self, _: &str, _: u32) -> Result<Vec<ch_agent::RawMember>, ch_agent::CallError> {
        Err(ch_agent::CallError::Other(0, "only supported on Windows".into()))
    }
    fn account_sid(&self, _: &str) -> Option<(String, ch_agent::SidType)> {
        None
    }
    fn host_of_ip(&self, _: std::net::IpAddr) -> Option<String> {
        None
    }
}

fn run_once(a: &RunArgs, srv: Option<&Server>) -> Result<()> {
    let targets: Vec<Target> = match (&a.targets, srv) {
        (Some(p), _) => parse_target_file(&std::fs::read_to_string(p).with_context(|| format!("reading {}", p.display()))?, None),
        (None, Some(s)) => s.targets()?,
        (None, None) => bail!("give --targets or a server to fetch them from"),
    };
    let opts = Options {
        threads: a.threads,
        own_account: own_account(),
        sessions: !a.no_sessions,
        local_groups: !a.no_local_groups,
        ca_keys: !a.no_ca_keys,
        agent_name: a.name.clone().or_else(|| std::env::var("COMPUTERNAME").ok()),
    };
    let t = Instant::now();
    let now = now_rfc3339();
    let file = collect(&probe(), &targets, &opts, &now);
    let st = file.meta.stats.unwrap_or_default();
    eprintln!(
        "{now}: {} targets, {} reachable, {} sessions, {} failed calls, {:.0}s",
        st.targets,
        st.reachable,
        st.sessions,
        st.failed_calls,
        t.elapsed().as_secs_f64()
    );
    let srv = srv.filter(|_| !a.no_upload);
    let uploaded = |r: &UploadResp| eprintln!("uploaded as {}{}", r.saved, r.note.as_ref().map(|n| format!(" ({n})")).unwrap_or_default());
    if let Some(dir) = &a.out {
        outbox::save(dir, &file, &now, srv.is_some())?;
    }
    match (srv, &a.out) {
        (Some(s), Some(dir)) => outbox::send_pending(s, dir, uploaded)?,
        (Some(s), None) => uploaded(&s.upload(&file)?),
        (None, _) => {}
    }
    Ok(())
}

fn main() -> Result<()> {
    match Cli::parse().cmd {
        Cmd::Run(a) => {
            let srv = if a.no_upload && a.targets.is_some() { None } else { Some(server(&a.server)?.with_retry(&RETRY)) };
            if a.no_upload && a.out.is_none() {
                bail!("--no-upload needs --out, or the results go nowhere");
            }
            match a.every {
                None => run_once(&a, srv.as_ref()),
                Some(0) => bail!("--every must be at least 1 minute"),
                Some(m) => loop {
                    let start = Instant::now();
                    if let Err(e) = run_once(&a, srv.as_ref()) {
                        eprintln!("run failed: {e:#}");
                    }
                    let wait = Duration::from_secs(m * 60).saturating_sub(start.elapsed());
                    std::thread::sleep(wait);
                },
            }
        }
        Cmd::Check { host, domain } => {
            let t = parse_target_file(&host, domain.as_deref());
            let opts = Options { threads: 1, own_account: own_account(), ..Options::default() };
            let f = collect(&probe(), &t, &opts, &now_rfc3339());
            println!("{}", serde_json::to_string_pretty(&f)?);
            Ok(())
        }
        Cmd::Targets(a) => {
            for t in server(&a)?.targets()? {
                println!("{}\t{}", t.name, t.sid.unwrap_or_default());
            }
            Ok(())
        }
    }
}
