//! Thin runtime facades over `garth` client features for authorized search,
//! Synthesis realtime collaboration, and offline portable archives.
//!
//! No state machines or validation rules are duplicated here; Inkson views
//! consume the `garth` types and entrypoints directly once wired.

// Staged module facades kept for upcoming UI screens without duplicating logic.
#[allow(unused_imports)]
pub use garth::{authorized_search, portable_archive, synthesis_collab};
