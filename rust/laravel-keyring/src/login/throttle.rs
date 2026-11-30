//! Sign-in attempts a minute, for one account and for one IP address.

use std::net::IpAddr;
use std::time::Duration;

use laravel::rate_limit::{self, Limit};

use crate::config::Limits;

/// The rate limiter keys for a sign in: one for the account, by the username
/// as typed once normalised, so a name nobody has is counted too, and one for
/// the address it came from.
pub fn keys(username: &str, ip: IpAddr) -> (String, String) {
    (
        format!("keyring:login:account:{username}"),
        format!("keyring:login:ip:{ip}"),
    )
}

/// Count this attempt against the limits. Returns how long until the next
/// attempt is allowed when either limit is used up. The address is counted
/// first, so an attempt it refuses doesn't count against the account.
pub async fn attempt(
    username: &str,
    ip: IpAddr,
    limits: &Limits,
) -> laravel::Result<Option<Duration>> {
    let (account, address) = keys(username, ip);

    if let Some(per_ip) = limits.per_ip
        && let Err(refused) = rate_limit::attempt(&address, Limit::per_minute(per_ip)).await?
    {
        return Ok(Some(refused.retry_after().into()));
    }

    match rate_limit::attempt(&account, Limit::per_minute(limits.per_account)).await? {
        Ok(_) => Ok(None),
        Err(refused) => Ok(Some(refused.retry_after().into())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_account_and_an_address_have_keys_of_their_own() {
        let (account, address) = keys("taylor@example.com", "127.0.0.1".parse().unwrap());

        assert_eq!(account, "keyring:login:account:taylor@example.com");
        assert_eq!(address, "keyring:login:ip:127.0.0.1");
    }
}
