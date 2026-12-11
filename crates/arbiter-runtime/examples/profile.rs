//! Times a fresh world (boot, first second, players joining) for a game and, with
//! `ARBITER_RUNTIME_PROFILE=1`, prints where Luau spent that time.
//!
//! `ARBITER_RUNTIME_PROFILE=1 cargo run --release -p arbiter-runtime --example profile -- <place or Rojo folder>`

use arbiter_runtime::fuzz::RunConfig;
use arbiter_runtime::{world, Program, Val, World};
use std::rc::Rc;
use std::time::Instant;

fn main() {
    let path = std::env::args()
        .nth(1)
        .expect("usage: profile <place or Rojo folder>");
    let program = Rc::new(Program::load(std::path::Path::new(&path)).expect("game loads"));
    let cfg = RunConfig {
        seed: 1,
        players: 2,
        studio: false,
        datastore_failures: false,
    };
    let t = Instant::now();
    let w = World::boot(program, cfg.world()).expect("boots");
    let booted = t.elapsed();
    w.advance(1.0).unwrap();
    let first_second = t.elapsed() - booted;
    w.add_player(1001, "Alice").unwrap();
    w.add_player(1002, "Bob").unwrap();
    w.advance(3.0).unwrap();
    let joined = t.elapsed() - booted - first_second;
    println!("boot {booted:?}, first second {first_second:?}, two players join {joined:?}");
    if let Ok(Val::Map(m)) = w.profile_dump() {
        let mut v: Vec<(String, f64)> = m
            .iter()
            .filter_map(|(k, v)| v.as_f64().map(|x| (k.clone(), x)))
            .collect();
        v.sort_by(|a, b| b.1.total_cmp(&a.1));
        println!("time per thread (by where its function starts):");
        for (k, x) in v.iter().take(10) {
            println!("  {x:.3}s {k}");
        }
    }
    let samples = world::profile_samples();
    if !samples.is_empty() {
        println!("hottest stacks (innermost first):");
        for (k, n) in samples.iter().take(15) {
            println!("  {n} {k}");
        }
    }
}
