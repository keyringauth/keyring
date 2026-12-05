//! Small counterparts of the PHP package's `Keyring` facade: naming a
//! browser as Keyring names one, and which factors the application has.

use crate::config::KeyringConfig;
use crate::login::Factor;

/// A user agent as a name people recognise, like "Firefox on Windows", as
/// the PHP package's `Keyring::describeDevice()` names it wherever Keyring
/// names a browser: by the application's describer
/// ([`Devices::describe_using`](crate::config::Devices::describe_using))
/// when it gave one, else Keyring's own reading
/// ([`describe_user_agent`](crate::describe_user_agent)). `None` for no
/// user agent, or one neither can name. A describer that panics is
/// reported and gives no name, and a name is cut to 255 characters.
pub fn describe_device(user_agent: Option<&str>) -> Option<String> {
    crate::sessions::describe_device(user_agent)
}

/// The visitor's IP address as Keyring sees it: what
/// [`KeyringConfig::client_ip_using`] gives, or `Request::ip()`. A
/// `record_ips_using` of your own shortens this one.
pub fn client_ip(request: &laravel::http::Request) -> std::net::IpAddr {
    laravel::config()
        .section::<KeyringConfig>()
        .client_ip(request)
}

/// Whether the application has the factor with this key, such as `totp`,
/// as the PHP package's `Keyring::hasFactor()`: the crate's own that
/// [`KeyringConfig::factors`] keeps, security keys once
/// `webauthn.security_keys` is set, emailed codes once `email_codes` is,
/// single sign-on once `features.sso` is on with a provider, and a factor
/// of the application's own once it's given to the provider.
pub fn has_factor(key: &str) -> bool {
    has(&config(), &Factor::from_key(key))
}

/// Whether the application has the factor: Keyring's own check, but for
/// single sign-on, which Keyring keeps reading links of with the feature
/// off (so a user with one is refused rather than let past it), and which
/// the application only has while it's on.
fn has(config: &KeyringConfig, factor: &Factor) -> bool {
    match factor {
        Factor::Sso => crate::sso::enabled(config),
        factor => config.registers(factor),
    }
}

/// The keys of the factors the application has, as the PHP package's
/// `Keyring::registered()` lists them: those [`has_factor`] says it has.
pub fn registered_factors() -> Vec<String> {
    let config = config();

    [
        Factor::Password,
        Factor::Totp,
        Factor::Recovery,
        Factor::Passkey,
        Factor::SecurityKey,
    ]
    .into_iter()
    .chain(
        config
            .webauthn
            .keys
            .iter()
            .map(|keys| Factor::Key(keys.key.clone())),
    )
    .chain([Factor::EmailCode, Factor::Sso])
    .chain(
        config
            .code_factors
            .iter()
            .map(|settings| Factor::Code(settings.key.clone())),
    )
    .chain(
        config
            .primary_factors
            .iter()
            .map(|settings| Factor::Primary(settings.key.clone())),
    )
    .chain(
        config
            .second_factors
            .iter()
            .map(|settings| Factor::Second(settings.key.clone())),
    )
    .filter(|factor| has(&config, factor))
    .map(|factor| factor.key().to_owned())
    .collect()
}

fn config() -> KeyringConfig {
    laravel::config().section::<KeyringConfig>().clone()
}
