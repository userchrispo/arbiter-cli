//! Boots a game and prints what happened: `cargo run --release --example boot -- <path>`
use std::rc::Rc;
use std::time::Instant;

use arbiter_runtime::{Program, World, WorldConfig};

fn main() {
    let path = std::env::args()
        .nth(1)
        .expect("path to a place or Rojo project");
    let t = Instant::now();
    let program = Rc::new(Program::load(std::path::Path::new(&path)).expect("load"));
    println!(
        "loaded {} nodes, {} scripts ({} boot) in {:?}",
        program.nodes.len(),
        program.scripts.len(),
        program.boot_scripts.len(),
        t.elapsed()
    );
    for s in &program.scripts {
        if let Err(e) = &s.bytecode {
            println!("compile error {}: {e}", s.path);
        }
    }
    let t = Instant::now();
    let w = World::boot(program, WorldConfig::default()).expect("boot");
    println!("booted in {:?}", t.elapsed());
    w.advance(2.0).unwrap();
    w.add_player(1001, "Alice").unwrap();
    w.add_player(1002, "Bob").unwrap();
    let t = Instant::now();
    w.advance(10.0).unwrap();
    println!("advanced 10s in {:?}", t.elapsed());
    for h in w.handlers().unwrap() {
        println!("handler {} listeners={}", h.name(), h.listeners);
    }
    println!("snapshot {:?}", w.snapshot().unwrap());
    let st = w.state.borrow();
    for (l, m) in st.logs.iter().take(40) {
        println!("[{l}] {m}");
    }
    for e in st.errors.iter().take(20) {
        println!("ERROR ({}) {}\n{}", e.context, e.message, e.traceback);
    }
    println!("unmodelled: {:?}", st.unmodelled);
    println!("notes: {:?}", st.notes);
    let kinds: std::collections::BTreeMap<String, usize> =
        st.events.iter().fold(Default::default(), |mut m, e| {
            *m.entry(e.kind.clone()).or_default() += 1;
            m
        });
    println!("events: {kinds:?}");
}
