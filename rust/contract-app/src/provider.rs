//! The `X-Keyring-Test-Provider` header: runs a single request as if the
//! suite's `contract` identity provider were configured differently (`never`,
//! `gone`, or `renamed`), using Keyring's task-local config override so
//! concurrent requests never race. Mirrors the PHP contract app's
//! `OtherProvider` middleware.

use laravel::http::{Middleware, Next, Request, Response};
use laravel_keyring::KeyringConfig;
use laravel_keyring::sso::{SsoFreshness, SsoProvider};

const HEADER: &str = "x-keyring-test-provider";

#[derive(Debug, Clone, Copy, Default)]
pub struct OtherProvider;

impl Middleware for OtherProvider {
    async fn handle(&self, request: Request, next: Next) -> laravel::Result<Response> {
        let Some(config) = request.header(HEADER).and_then(override_for) else {
            return Ok(next.run(request).await);
        };

        Ok(Box::pin(laravel_keyring::with_config_override(
            config,
            next.run(request),
        ))
        .await)
    }
}

fn override_for(mode: &str) -> Option<KeyringConfig> {
    let mut config = laravel::config().section::<KeyringConfig>().clone();
    let contract = config
        .sso
        .providers
        .iter()
        .find(|provider| provider.name == "contract")?
        .clone();

    match mode {
        "never" => {
            for provider in &mut config.sso.providers {
                if provider.name == "contract" {
                    provider.freshness = Some(SsoFreshness::Never);
                }
            }
        }
        "gone" => {
            config.sso.providers = vec![SsoProvider {
                name: "another".to_owned(),
                issuer: Some("https://another.example".to_owned()),
                ..contract
            }];
        }
        "renamed" => {
            config.sso.providers = vec![SsoProvider {
                name: "renamed".to_owned(),
                ..contract
            }];
        }
        _ => return None,
    }

    Some(config)
}
