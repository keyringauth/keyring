use std::marker::PhantomData;

use laravel::auth::Authenticatable;
use laravel::config::{Config, Env};
use laravel::container::Registrar;
use laravel::foundation::ServiceProvider;

use crate::config::KeyringConfig;

/// Keyring's entry point: its config defaults, its migrations and its
/// routes, for users of type `U`.
///
/// `U` is the user type of the application's session guard, which the
/// application registers itself: a package can't add a guard from a
/// provider, since the `Registrar` has no handle on the auth config.
///
/// ```no_run
/// # #[derive(Clone)] struct User;
/// # impl laravel::auth::Authenticatable for User {
/// #     type Id = i64;
/// #     fn auth_id(&self) -> i64 { 1 }
/// #     fn auth_password(&self) -> Option<&laravel::hash::PasswordHash> { None }
/// #     fn remember_token(&self) -> Option<&str> { None }
/// # }
/// use laravel_keyring::KeyringServiceProvider;
///
/// laravel::Application::configure().with_providers(|providers| {
///     providers.add(KeyringServiceProvider::<User>::new());
/// });
/// ```
pub struct KeyringServiceProvider<U>(PhantomData<fn() -> U>);

impl<U> KeyringServiceProvider<U> {
    pub fn new() -> Self {
        Self(PhantomData)
    }
}

impl<U> Default for KeyringServiceProvider<U> {
    fn default() -> Self {
        Self::new()
    }
}

impl<U: Authenticatable> ServiceProvider for KeyringServiceProvider<U> {
    fn config(&self, config: &mut Config, env: &Env) {
        config.set(KeyringConfig::from_env(env));
    }

    fn register(&self, app: &mut Registrar) {
        app.migrations()
            .add(laravel::db::migrations!("database/migrations"));
        app.routing().web(crate::http::routes::<U>);
    }
}
