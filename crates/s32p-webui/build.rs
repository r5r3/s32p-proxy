//! Rebuild this crate when the frontend changes.
//!
//! `rust-embed` reads `webui-frontend/dist/` at compile time, and a file
//! appearing there — Vite's names carry a content hash, so every build is a
//! new file — is not something cargo would otherwise notice. Without this, a
//! rebuilt frontend and a binary that still serves the previous one is a
//! confusing afternoon.

fn main() {
    println!("cargo:rerun-if-changed=../../webui-frontend/dist");
}
