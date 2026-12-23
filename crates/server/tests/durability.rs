//! What a restart, a crash or an unlucky moment must not change: a deleted
//! built-in admin stays deleted, a damaged newest graph does not hide the
//! older ones, marks made while a graph is installed reach it, and files that
//! cannot be removed do not stop retention.

use ch_model::flags;
use ch_server::auth::{Auth, Role};
use ch_server::state::AppState;
use std::path::{Path, PathBuf};

fn dir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("ch-durability-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn graph(d: &Path) -> ch_store::Graph {
    let up = d.join("in");
    std::fs::create_dir_all(&up).unwrap();
    ch_synth::generate(&ch_synth::SynthConfig { users: 60, computers: 20, groups: 10, seed: 5 }, &up).unwrap();
    ch_ingest::build_graph(std::slice::from_ref(&up), &ch_ingest::IngestOptions::default()).unwrap().graph
}

#[test]
fn a_deleted_admin_stays_deleted() {
    let d = dir("admin");
    let file = d.join("admin_password");
    let (a, first) = Auth::init(&d).unwrap();
    let first = first.expect("generated");
    assert!(file.exists());
    a.create("dana", "a-long-password-1", Role::Admin).unwrap();
    a.update("admin", None, Some("another-password-2"), None).unwrap();
    assert!(!file.exists(), "the first password is no use any more");
    a.delete("admin").unwrap();
    drop(a);
    // Even with the file of an older version still there.
    std::fs::write(&file, &first).unwrap();
    let (b, again) = Auth::init(&d).unwrap();
    assert!(again.is_none() && b.get("admin").is_none() && b.login("admin", &first).is_err());
    assert!(b.login("dana", "a-long-password-1").is_ok());
    drop(b);
    // The way back in when no other admin can sign in.
    std::fs::remove_file(&file).unwrap();
    std::env::set_var("COPPERHOUND_SSO_BREAK_GLASS", "1");
    let (c, new) = Auth::init(&d).unwrap();
    std::env::remove_var("COPPERHOUND_SSO_BREAK_GLASS");
    let new = new.expect("generated again");
    assert!(new != first && c.login("admin", &new).is_ok() && c.get("dana").is_some());
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn an_older_graph_loads_when_the_newest_is_damaged() {
    let d = dir("graphs");
    let g = graph(&d);
    let graphs = d.join("srv/graphs");
    let at = |n: u64| graphs.join(format!("g-{n:015}"));
    g.write(&at(1000)).unwrap();
    g.write(&at(2000)).unwrap();
    g.write(&at(3000)).unwrap();
    assert!(!at(3000).join("meta.json.tmp").exists());
    std::fs::write(at(3000).join("meta.json"), "").unwrap();
    std::fs::write(at(2000).join("nodes.kind"), "").unwrap();
    // A write that never finished.
    std::fs::create_dir_all(at(4000)).unwrap();
    std::fs::write(at(4000).join("nodes.kind"), "x").unwrap();
    std::fs::create_dir_all(graphs.join("notes")).unwrap();
    let (st, _) = AppState::new(d.join("srv"), None).unwrap();
    let loaded = st.graph.read().as_ref().map(|l| l.dir.clone());
    assert_eq!(loaded, Some(at(1000)));
    assert!(!at(4000).exists(), "unfinished graphs are removed");
    assert!(graphs.join("notes").exists() && at(3000).exists(), "nothing else is");
    *st.graph.write() = None;
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn marks_made_during_an_install_reach_the_new_graph() {
    let d = dir("marks");
    let g = graph(&d);
    let users: Vec<u32> = (0..g.node_count() as u32).filter(|&i| g.kind(i) == ch_model::NodeKind::User && !g.has_flag(i, flags::TIER0)).collect();
    let [old, new] = [users[0], users[1]].map(|u| g.oid(u).to_string());
    let gdir = d.join("srv/graphs/g-000000000001000");
    g.write(&gdir).unwrap();
    let (st, _) = AppState::new(d.join("srv"), None).unwrap();
    st.marks.lock().tier0_add = vec![old.clone()];
    // The install waits for this reader with its copy of the marks taken.
    let reading = st.graph.read();
    let g2 = ch_store::Graph::open(&gdir).unwrap();
    let st2 = st.clone();
    let t = std::thread::spawn(move || st2.install(g2, gdir));
    std::thread::sleep(std::time::Duration::from_millis(1500));
    {
        let mut m = st.marks.lock();
        m.tier0_add = vec![new.clone()];
        m.owned = vec![old.clone()];
    }
    drop(reading);
    t.join().unwrap();
    let guard = st.graph.read();
    let g = &guard.as_ref().unwrap().graph;
    let has = |oid: &str, f: u32| g.has_flag(g.lookup(oid).unwrap(), f);
    assert!(has(&new, flags::TIER0) && !has(&old, flags::TIER0) && has(&old, flags::OWNED));
    drop(guard);
    *st.graph.write() = None;
    let _ = std::fs::remove_dir_all(&d);
}

/// Windows refuses to delete an open file.
#[cfg(windows)]
#[test]
fn a_locked_upload_does_not_stop_retention() {
    use std::os::windows::fs::OpenOptionsExt;
    use std::time::{Duration, SystemTime};
    let d = dir("retention");
    let (st, _) = AppState::new(d.clone(), None).unwrap();
    let up = st.uploads_dir();
    std::fs::create_dir_all(&up).unwrap();
    for n in ["a.json", "b.json", "c.json"] {
        std::fs::write(up.join(n), "{}").unwrap();
        let f = std::fs::File::options().write(true).open(up.join(n)).unwrap();
        f.set_modified(SystemTime::now() - Duration::from_secs(90 * 86_400)).unwrap();
    }
    let locked = std::fs::OpenOptions::new().read(true).share_mode(1).open(up.join("b.json")).unwrap();
    st.settings.lock().retention.uploads_days = 30;
    let r = st.settings.lock().retention.clone();
    let rep = ch_server::retention::pass(&st, &r, SystemTime::now(), true).unwrap();
    assert_eq!(rep.uploads, ["a.json", "c.json"]);
    assert!(rep.errors.len() == 1 && rep.errors[0].contains("b.json"), "{:?}", rep.errors);
    drop(locked);
    let _ = std::fs::remove_dir_all(&d);
}
