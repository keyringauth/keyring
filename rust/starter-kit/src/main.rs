//! Runs the application `lib.rs` sets up: `cargo run` serves it, and
//! `cargo run -- migrate` and the rest are its console commands.

use std::process::ExitCode;

fn main() -> ExitCode {
    keyring_starter_kit::app().run()
}
