//! Arbiter's Luau runtime: runs a Roblox game's own server scripts against a mock
//! Roblox server with fake players, so a static finding can be confirmed by an exploit
//! that actually works, and replayed.
//!
//! - [`program`] loads the place (or Rojo project) once and compiles its scripts.
//! - [`world`] boots one sandboxed server from a program and drives it.
//! - [`fuzz`] searches for action sequences that break the game's economy rules,
//!   shrinks them, and writes replay files.

pub mod fuzz;
pub mod program;
pub mod value;
pub mod world;

pub use program::Program;
pub use value::Val;
pub use world::{World, WorldConfig};
