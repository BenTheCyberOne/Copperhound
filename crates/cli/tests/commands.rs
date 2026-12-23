//! The `copperhound` binary itself: arguments that must not be ignored.

use std::path::PathBuf;
use std::process::{Command, Output, Stdio};

fn copperhound(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_copperhound"))
        .args(args)
        .env_remove("COPPERHOUND_TOKEN")
        .env_remove("COPPERHOUND_URL")
        .env_remove("COPPERHOUND_ALLOW_HTTP")
        .stdin(Stdio::null())
        .output()
        .unwrap()
}

fn err(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

fn scratch(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("ch-cli-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

#[test]
fn search_kind_is_resolved_or_refused() {
    let d = scratch("search");
    let input = d.join("og.json");
    std::fs::write(
        &input,
        r#"{"graph":{"nodes":[
            {"id":"GH-1","kinds":["GHUser"],"properties":{"name":"ALICE-GH"}},
            {"id":"S-1-5-21-1-2-3-1101","kinds":["User"],"properties":{"name":"ALICE@CORP.LOCAL"}}],"edges":[]}}"#,
    )
    .unwrap();
    let (input, graph) = (input.to_str().unwrap().to_string(), d.join("g.chg").to_str().unwrap().to_string());
    let o = copperhound(&["ingest", &input, "-o", &graph]);
    assert!(o.status.success(), "{}", err(&o));
    let hits = |kind: &str| {
        let o = copperhound(&["search", &graph, "alice", "--kind", kind]);
        assert!(o.status.success(), "{kind}: {}", err(&o));
        let out = String::from_utf8(o.stdout).unwrap();
        (out.contains("ALICE-GH"), out.contains("ALICE@CORP.LOCAL"))
    };
    assert_eq!(hits("user"), (false, true));
    assert_eq!(hits("ghuser"), (true, false));
    let o = copperhound(&["search", &graph, "alice", "--kind", "Usr"]);
    assert!(!o.status.success());
    assert!(err(&o).contains("no node kind named 'Usr'"), "{}", err(&o));
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn mcp_keeps_the_token_off_the_network_and_the_command_line() {
    let d = scratch("mcp");
    let file = d.join("token");
    std::fs::write(&file, "cht_x\n").unwrap();
    let file = file.to_str().unwrap();
    // stdin is empty, so an accepted bridge ends at once without a request.
    let mcp = |server: &str, extra: &[&str]| copperhound(&[&["mcp", "--server", server], extra].concat());
    for ok in ["https://ch.corp.local", "http://127.0.0.1:1", "http://[::1]:1", "http://localhost:1"] {
        let o = mcp(ok, &["--token-file", file]);
        assert!(o.status.success() && o.stderr.is_empty(), "{ok}: {}", err(&o));
    }
    let o = mcp("http://ch.corp.local", &["--token-file", file]);
    assert!(!o.status.success() && err(&o).contains("--allow-http"), "{}", err(&o));
    assert!(mcp("http://ch.corp.local", &["--token-file", file, "--allow-http"]).status.success());
    // --token still works, with a warning; the variable needs none.
    let o = mcp("https://ch.corp.local", &["--token", "cht_x"]);
    assert!(o.status.success() && err(&o).contains("warning"), "{}", err(&o));
    for (allow, ok) in [("1", true), ("0", false)] {
        let o = Command::new(env!("CARGO_BIN_EXE_copperhound"))
            .args(["mcp", "--server", "http://ch.corp.local"])
            .env("COPPERHOUND_TOKEN", "cht_x")
            .env("COPPERHOUND_ALLOW_HTTP", allow)
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert_eq!((o.status.success(), o.stderr.is_empty()), (ok, ok), "{}", err(&o));
    }
    assert!(!mcp("https://ch.corp.local", &[]).status.success());
    let _ = std::fs::remove_dir_all(&d);
}
