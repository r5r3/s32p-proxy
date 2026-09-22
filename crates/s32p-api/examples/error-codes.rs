//! Every error code this API can answer with, one per line.
//!
//! `pixi run check-i18n` (web UI design §6.3) holds both translation
//! catalogues to this list. It reads it from here rather than by parsing
//! `error.rs`, so the list is the one the compiler keeps complete —
//! `ErrorCode::ALL` stops compiling when a variant is added without being
//! listed — and not one a regular expression believes in.

fn main() {
    for code in s32p_api::ErrorCode::ALL {
        println!("{}", code.as_str());
    }
}
