//! Times building environment views of a graph directory:
//! `cargo run --release -p ch-server --example view_bench -- <graph dir>`.

use ch_server::state::Loaded;
use std::time::Instant;

fn main() -> anyhow::Result<()> {
    let dir = std::path::PathBuf::from(std::env::args().nth(1).expect("graph dir"));
    let g = ch_store::Graph::open(&dir)?;
    let full = Loaded::new(g, dir, 1);
    let envs = ch_server::env::compute(&full.graph);
    println!("{} nodes, {} edges, {} environments", full.graph.node_count(), full.graph.edge_count(), envs.list.len());
    for e in envs.list.iter().filter(|e| e.objects > 0) {
        let t = Instant::now();
        let keep = ch_server::view::keep_mask(&full, std::slice::from_ref(&e.id));
        let mask = t.elapsed();
        let (s, _) = full.graph.subgraph(&keep)?;
        let l = Loaded::new(s, full.dir.clone(), 1);
        println!(
            "{:<30} {:>8} nodes {:>9} edges  mask {:>6.0} ms  total {:>6.0} ms",
            e.name,
            l.graph.node_count(),
            l.graph.edge_count(),
            mask.as_secs_f64() * 1e3,
            t.elapsed().as_secs_f64() * 1e3
        );
    }
    Ok(())
}
