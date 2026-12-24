//! The crate's integration tests, in one binary with a module for each area:
//! a binary for each file would link the crate and its dependencies once a
//! file, which was most of what building the tests cost.
//! `cargo test --test it sessions::` runs one module's tests.
//!
//! The modules share a process, as the tests in one module always have: a
//! test keeps what it records in its own module's statics, and runs on a
//! database it borrows for itself (see [`support::database`]).

mod support;

mod account_change_failures;
mod account_change_trust;
mod accounts;
mod app_rules;
mod assurance;
mod auth_events;
mod authenticators;
mod bearer_tokens;
mod cache_registry;
mod challenge;
mod codes;
mod console;
mod database_registry;
mod deletion;
mod device_routes;
mod devices;
mod email_changes;
mod email_greeting;
mod email_sign_in;
mod enrollment;
mod factors;
mod flow_emails;
mod force_remove;
mod impersonation;
mod impersonation_api;
mod import_passkeys;
mod keyring_api;
mod last_login_method;
mod lock;
mod notice_locations;
mod notice_times;
mod own_routes;
mod own_sign_out;
mod pages;
mod passkeys;
mod password_removal;
mod password_rules;
mod passwordless;
mod pipeline;
mod pipeline_dangerously;
mod primary_factors;
mod registry_sign_out_race;
mod remember;
mod request_guard_gates;
mod requirement;
mod revoking;
mod risk;
mod routes;
mod second_factors;
mod security_log;
mod session_assurance;
mod session_registry;
mod sessions;
mod sessions_api;
mod sign_in;
mod sign_in_api;
mod sign_in_links;
mod sso;
mod sso_apple;
mod sso_apple_flows;
mod sso_apple_tokens;
mod sso_bases;
mod sso_drivers;
mod sso_flows;
mod sso_providers;
mod step_up;
mod step_up_api;
mod stored_times;
mod testing_acting;
mod testing_conformance;
mod testing_fake;
mod testing_idp;
mod testing_virtual;
mod throttle;
mod user_keyring;
mod verification;
