//! Test-only Module: proves a misbehaving Module can't take the core down. Routes:
//! `/test/ok`, `/test/panic`, `/test/loop` (never returns), `/test/sleep` (blocks in WASI), `/test/oom` (allocates without end),
//! `/test/caller` (searches with a forged caller handle). Never shipped.

#[cfg(target_arch = "wasm32")]
mod guest;
