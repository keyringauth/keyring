//! What Keyring reads from identity providers, the PHP package's `Metadata`:
//! their discovery documents and signing keys, cached in `sso.store` for
//! `sso.cache_for` once they've been checked.
//!
//! A provider rotates its keys by publishing the new one before signing
//! with it. A token signed with a key Keyring hasn't seen sends it back for
//! the keys again, but only once every [`REFETCH_EVERY`] for each provider.
//!
//! A document or key set that couldn't be read isn't asked for again for
//! [`FAILURE_FOR`], so while a provider is down, or has stopped answering,
//! each request that needs it (a stranger's notification, say) fails at
//! once rather than making a request of its own.

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use laravel::http::client::{self, Client};
use laravel::time::ToSpan;
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

use super::{SsoFailed, SsoFailure};
use crate::config::KeyringConfig;

pub(crate) const REFETCH_EVERY: Duration = Duration::from_secs(60);

/// How long a document or key set that couldn't be read is left before it's
/// asked for again, as the PHP package's `Metadata::FAILURE_FOR`: long
/// enough that a provider that's down isn't asked with every request, and
/// short enough that it's read again soon after it's back.
pub(crate) const FAILURE_FOR: Duration = Duration::from_secs(30);

pub(crate) struct Metadata {
    store: Option<String>,
    cache_for: Duration,
}

impl Metadata {
    /// Kept where the application's `sso` config says.
    pub(crate) fn current() -> Self {
        let config = laravel::config();
        let sso = &config.section::<KeyringConfig>().sso;

        Self {
            store: sso.store.clone(),
            cache_for: sso.cache_for,
        }
    }

    /// Everything the provider says about itself at this URL. `check` is
    /// given the document before it's cached, and fails for one that's no
    /// use, so a bad answer is asked for again next time.
    pub(crate) async fn discover(
        &self,
        url: &str,
        check: impl FnOnce(&Map<String, Value>) -> Result<(), SsoFailed>,
    ) -> laravel::Result<Map<String, Value>> {
        let key = format!("keyring:sso:discovery:{}", digest(url));

        if let Some(document) = self.cached::<Map<String, Value>>(&key).await {
            return Ok(document);
        }

        let document = self
            .unless_failed(url, async || {
                let document = fetch(&http(), url).await?;
                check(&document)?;

                Ok(document)
            })
            .await?;
        self.put(&key, &document).await?;

        Ok(document)
    }

    /// The keys the provider signs with, as published at this URL, read
    /// with `client`.
    pub(crate) async fn keys(
        &self,
        client: &Client,
        url: &str,
    ) -> laravel::Result<Vec<Map<String, Value>>> {
        let key = keys_key(url);

        if let Some(keys) = self.cached::<Vec<Map<String, Value>>>(&key).await {
            return Ok(keys);
        }

        let keys = self
            .unless_failed(url, async || fetch_keys(client, url).await)
            .await?;
        self.put(&key, &keys).await?;

        Ok(keys)
    }

    /// The keys read again, past the cache, or `None` when they were read
    /// again too recently to ask once more.
    pub(crate) async fn refresh_keys(
        &self,
        client: &Client,
        url: &str,
    ) -> laravel::Result<Option<Vec<Map<String, Value>>>> {
        let refetched = format!("keyring:sso:refetched:{}", digest(url));

        let added = match &self.store {
            Some(store) => {
                laravel::cache::store(store)?
                    .add(&refetched, true, REFETCH_EVERY)
                    .await?
            }
            None => laravel::cache::add(&refetched, true, REFETCH_EVERY).await?,
        };

        if !added {
            return Ok(None);
        }

        let keys = self
            .unless_failed(url, async || fetch_keys(client, url).await)
            .await?;
        self.put(&keys_key(url), &keys).await?;

        Ok(Some(keys))
    }

    /// What `read` gives, unless reading the URL failed as unavailable in
    /// the last [`FAILURE_FOR`], which is remembered, so it isn't tried
    /// again until then. Remembered as a key that's there or not, whatever
    /// its value, as the PHP package remembers it, so the packages read each
    /// other's in a shared store.
    async fn unless_failed<T>(
        &self,
        url: &str,
        read: impl AsyncFnOnce() -> laravel::Result<T>,
    ) -> laravel::Result<T> {
        let failed = format!("keyring:sso:failed:{}", digest(url));
        let seconds = FAILURE_FOR.as_secs();

        if self.has(&failed).await {
            return Err(SsoFailed::because(
                SsoFailure::Unavailable,
                format!("[{url}] could not be read in the last {seconds} seconds, so it isn't asked for again yet."),
            )
            .into());
        }

        let read = read().await;
        let unavailable = read.as_ref().err().is_some_and(|error| {
            error
                .downcast_ref::<SsoFailed>()
                .is_some_and(|failure| failure.reason == SsoFailure::Unavailable)
        });

        if unavailable && let Err(error) = self.put_for(&failed, &true, FAILURE_FOR).await {
            laravel::report(error);
        }

        read
    }

    /// A value in the store. One that can't be read, such as one the PHP
    /// side wrote in its own serialisation to a shared store, is fetched
    /// again rather than failing the sign in.
    async fn cached<T: serde::de::DeserializeOwned>(&self, key: &str) -> Option<T> {
        let found = match &self.store {
            Some(store) => match laravel::cache::store(store) {
                Ok(store) => store.get::<T>(key).await,
                Err(error) => Err(error),
            },
            None => laravel::cache::get::<T>(key).await,
        };

        found.ok().flatten()
    }

    async fn put(&self, key: &str, value: &impl serde::Serialize) -> laravel::Result<()> {
        self.put_for(key, value, self.cache_for).await
    }

    async fn put_for(
        &self,
        key: &str,
        value: &impl serde::Serialize,
        lasts: Duration,
    ) -> laravel::Result<()> {
        match &self.store {
            Some(store) => laravel::cache::store(store)?.put(key, value, lasts).await,
            None => laravel::cache::put(key, value, lasts).await,
        }
    }

    /// Whether the store has the key. One that can't be asked is taken as
    /// not there, so the provider is asked rather than every sign in failing.
    async fn has(&self, key: &str) -> bool {
        let found = match &self.store {
            Some(store) => match laravel::cache::store(store) {
                Ok(store) => store.has(key).await,
                Err(error) => Err(error),
            },
            None => laravel::cache::has(key).await,
        };

        found.unwrap_or(false)
    }
}

fn keys_key(url: &str) -> String {
    format!("keyring:sso:keys:{}", digest(url))
}

fn digest(url: &str) -> String {
    hex::encode(Sha256::digest(url.as_bytes()))
}

/// How Keyring calls a provider, as the PHP package's `Metadata::http()`:
/// briefly (5 seconds to connect, 10 in all), and only the URL it was
/// given. A redirect isn't followed, so a provider's endpoint can't hand the
/// request, and what's in it, to somewhere else. A driver of the
/// application's own makes its requests to the provider with it.
pub fn http() -> Client {
    Client::new()
        .connect_timeout(5.seconds())
        .timeout(10.seconds())
        .configure_transport(|transport| {
            transport.redirect(client::reqwest::redirect::Policy::none())
        })
}

/// [`http()`] for a request Keyring makes to a provider's endpoint that has
/// to stay on the public internet, or `None` when the URL is
/// [inward](is_inward). The name is looked up once, for the check, and the
/// client connects only to the addresses it found rather than looking it up
/// again, so a name that answers with a public address for the check and a
/// private one for the request (DNS rebinding) can't move the request. A
/// name with a dot that didn't resolve is given no addresses, so its request
/// fails.
///
/// A proxy (`HTTPS_PROXY`) looks the name up for itself, so behind one the
/// addresses aren't held to: what the proxy can reach is the proxy's to
/// limit.
pub(crate) async fn public_http(url: &str) -> Option<Client> {
    public_http_with(url, lookup).await
}

/// [`public_http`], resolving names with `resolve`.
async fn public_http_with(
    url: &str,
    resolve: impl AsyncFnOnce(&str) -> Vec<IpAddr>,
) -> Option<Client> {
    let addresses = public_addresses_with(url, resolve).await?;

    Some(match url::Url::parse(url).ok()?.host() {
        Some(url::Host::Domain(host)) => pinned(http(), host, &addresses),
        _ => http(),
    })
}

/// The client, connecting to `host` only at these addresses, on the port
/// the URL names or its scheme's own.
fn pinned(client: Client, host: &str, addresses: &[IpAddr]) -> Client {
    let host = host.to_owned();
    let addresses: Vec<SocketAddr> = addresses
        .iter()
        .map(|address| SocketAddr::new(*address, 0))
        .collect();

    client.configure_transport(move |transport| transport.resolve_to_addrs(&host, &addresses))
}

/// The JSON object at the URL, which has to be HTTPS, read with `client`.
pub(crate) async fn fetch(client: &Client, url: &str) -> laravel::Result<Map<String, Value>> {
    if !is_secure(url, true) {
        return Err(SsoFailed::because(
            SsoFailure::Unavailable,
            format!("[{url}] is not an HTTPS URL."),
        )
        .into());
    }

    let unreadable = || {
        SsoFailed::because(
            SsoFailure::Unavailable,
            format!("[{url}] could not be read."),
        )
    };

    let response = client
        .get(url)
        .accept_json()
        .send()
        .await
        .map_err(|_| unreadable())?;

    if !response.successful() {
        return Err(unreadable().into());
    }

    match response.json::<Value>() {
        Ok(Value::Object(document)) => Ok(document),
        Ok(_) => Err(SsoFailed::because(
            SsoFailure::Unavailable,
            format!("[{url}] did not answer with a JSON object."),
        )
        .into()),
        Err(_) => Err(unreadable().into()),
    }
}

async fn fetch_keys(client: &Client, url: &str) -> laravel::Result<Vec<Map<String, Value>>> {
    let keys: Vec<Map<String, Value>> = match fetch(client, url).await?.remove("keys") {
        Some(Value::Array(keys)) => keys
            .into_iter()
            .filter_map(|key| match key {
                Value::Object(key) => Some(key),
                _ => None,
            })
            .collect(),
        _ => Vec::new(),
    };

    // Failed, so it isn't cached: a provider signs with at least one.
    if keys.is_empty() {
        return Err(SsoFailed::because(
            SsoFailure::Unavailable,
            format!("[{url}] did not list any keys."),
        )
        .into());
    }

    Ok(keys)
}

/// HTTPS, or with `local`, plain HTTP to this machine, for a provider run
/// locally while developing. Anything else could be read or changed on its
/// way.
pub fn is_secure(url: &str, local: bool) -> bool {
    let Ok(parsed) = url::Url::parse(url) else {
        return false;
    };

    if parsed.host().is_none() {
        return false;
    }

    match parsed.scheme() {
        "https" => true,
        "http" => local && is_local(url),
        _ => false,
    }
}

/// Whether the URL is on this machine: localhost, 127.0.0.1 or [::1], with
/// or without a trailing dot.
pub fn is_local(url: &str) -> bool {
    matches!(host(url).as_str(), "localhost" | "127.0.0.1" | "::1")
}

/// Whether both URLs are on the same host and port, the scheme's own port
/// when they name none. A URL that doesn't parse, or has no host or port,
/// is never the same host as anything, not even itself.
pub fn same_host(url: &str, other: &str) -> bool {
    let place = |url: &str| {
        let port = url::Url::parse(url).ok()?.port_or_known_default()?;
        let host = host(url);

        (!host.is_empty()).then_some((host, port))
    };

    match (place(url), place(other)) {
        (Some(url), Some(other)) => url == other,
        _ => false,
    }
}

/// The URL's host in lowercase, without IPv6's brackets or the trailing
/// dot that names the same host.
fn host(url: &str) -> String {
    url::Url::parse(url)
        .ok()
        .and_then(|url| url.host_str().map(str::to_lowercase))
        .unwrap_or_default()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_owned()
}

/// Whether the URL's host is, or resolves to, an address that isn't on the
/// public internet, as the PHP package's `Metadata::isInward()`: loopback,
/// private, link-local, carrier-grade NAT, multicast or reserved, IPv4 and
/// IPv6 alike. `localhost` and anything under it counts, as does a name
/// without a dot that doesn't resolve. A name with a dot that doesn't
/// resolve is let through: the request to it fails anyway.
///
/// The URL parser reads an IPv4 address written some other way (`0x7f.1`,
/// `2130706433`) as the address it is, decodes a percent-encoded host and
/// converts a Unicode one to punycode, so the host checked is the one the
/// client would reach. On its own this can't stop DNS rebinding, as a
/// client that looks the name up again may be given another address:
/// Keyring's own requests to a provider's endpoints connect only to the
/// addresses this checked (see [`public_http`]).
pub async fn is_inward(url: &str) -> bool {
    is_inward_with(url, lookup).await
}

/// Every address the name has, or none when it can't be resolved.
async fn lookup(host: &str) -> Vec<IpAddr> {
    match tokio::net::lookup_host((host, 443)).await {
        Ok(found) => found.map(|address| address.ip()).collect(),
        Err(_) => Vec::new(),
    }
}

/// [`is_inward`], resolving names with `resolve`: every address a name has,
/// or none when it can't be resolved.
async fn is_inward_with(url: &str, resolve: impl AsyncFnOnce(&str) -> Vec<IpAddr>) -> bool {
    public_addresses_with(url, resolve).await.is_none()
}

/// The addresses the URL's host resolved to, every one of them public, or
/// `None` when it's [inward](is_inward): none for an IP address, which isn't
/// looked up, or a name with a dot that doesn't resolve.
async fn public_addresses_with(
    url: &str,
    resolve: impl AsyncFnOnce(&str) -> Vec<IpAddr>,
) -> Option<Vec<IpAddr>> {
    let Ok(parsed) = url::Url::parse(url) else {
        return None;
    };

    match parsed.host() {
        None => None,
        Some(url::Host::Ipv4(address)) => is_public(IpAddr::V4(address)).then(Vec::new),
        Some(url::Host::Ipv6(address)) => is_public(IpAddr::V6(address)).then(Vec::new),
        Some(url::Host::Domain(domain)) => {
            let domain = domain.trim_end_matches('.').to_lowercase();

            if domain.is_empty()
                || domain == "localhost"
                || domain.ends_with(".localhost")
                || !domain
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_'))
            {
                return None;
            }

            let addresses = resolve(&domain).await;

            if addresses.is_empty() {
                return domain.contains('.').then(Vec::new);
            }

            addresses
                .iter()
                .all(|address| is_public(*address))
                .then_some(addresses)
        }
    }
}

/// Whether the address is on the public internet, as RFC 6890's registry
/// and PHP's `FILTER_FLAG_GLOBAL_RANGE` say, without what that lets through
/// but isn't anywhere a provider could be: IPv4-compatible IPv6, the
/// local-use NAT64 prefix, site-local and multicast. An address on the
/// NAT64 prefix, or an IPv4-mapped one, is held to the IPv4 address in it.
pub(crate) fn is_public(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(address) => {
            let [a, b, c, _] = address.octets();

            !(a == 0
                || a == 10
                || a == 127
                || (a == 100 && (64..128).contains(&b))
                || (a == 169 && b == 254)
                || (a == 172 && (16..32).contains(&b))
                || (a == 192 && b == 0 && c == 0)
                || (a == 192 && b == 0 && c == 2)
                || (a == 192 && b == 168)
                || (a == 198 && (b == 18 || b == 19))
                || (a == 198 && b == 51 && c == 100)
                || (a == 203 && b == 0 && c == 113)
                || a >= 224)
        }
        IpAddr::V6(address) => {
            let segments = address.segments();

            if let Some(mapped) = address.to_ipv4_mapped() {
                return is_public(IpAddr::V4(mapped));
            }

            // 64:ff9b::/96 reaches the IPv4 address in its last 32 bits.
            if segments[..6] == [0x64, 0xff9b, 0, 0, 0, 0] {
                let octets = address.octets();

                return is_public(IpAddr::V4(std::net::Ipv4Addr::new(
                    octets[12], octets[13], octets[14], octets[15],
                )));
            }

            // IPv4-compatible (::/96) and IPv4-translated (::ffff:0:0/96),
            // which reach the IPv4 address in their last 32 bits too.
            !(segments[..6] == [0; 6]
                || segments[..6] == [0, 0, 0, 0, 0xffff, 0]
                || (segments[0] == 0x64 && segments[1] == 0xff9b && segments[2] == 1)
                || segments[..4] == [0x100, 0, 0, 0]
                || (segments[0] == 0x2001 && segments[1] < 0x200)
                || (segments[0] == 0x2001 && segments[1] == 0xdb8)
                || segments[0] == 0x2002
                || (segments[0] & 0xfe00) == 0xfc00
                || (segments[0] & 0xffc0) == 0xfe80
                || (segments[0] & 0xffc0) == 0xfec0
                || (segments[0] & 0xff00) == 0xff00)
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::{BufRead, BufReader, Write};
    use std::net::TcpListener;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    #[test]
    fn only_https_or_plain_http_to_this_machine_is_secure() {
        assert!(is_secure("https://idp.example.com", true));
        assert!(is_secure("http://localhost:8080", true));
        assert!(is_secure("http://127.0.0.1:8080/x", true));
        assert!(is_secure("http://[::1]/x", true));
        assert!(!is_secure("http://localhost:8080", false));
        assert!(!is_secure("http://idp.example.com", true));
        assert!(!is_secure("ftp://idp.example.com", true));
        assert!(!is_secure("not a url", true));
    }

    #[test]
    fn a_url_that_does_not_parse_is_never_the_same_host() {
        assert!(!same_host("not a url", "not a url"));
        assert!(!same_host("", ""));
        assert!(!same_host("https://idp.example.com", "not a url"));
        assert!(!same_host("not a url", "https://idp.example.com"));
        assert!(!same_host("mailto:a@example.com", "mailto:a@example.com"));
        assert!(!same_host("custom://host/x", "custom://host/x"));
    }

    #[test]
    fn the_same_host_needs_the_same_port() {
        assert!(same_host(
            "https://idp.example.com/token",
            "https://IDP.example.com."
        ));
        assert!(same_host(
            "https://idp.example.com:443/x",
            "https://idp.example.com"
        ));
        assert!(!same_host(
            "https://idp.example.com:8443/x",
            "https://idp.example.com"
        ));
        assert!(!same_host(
            "https://other.example.com/x",
            "https://idp.example.com"
        ));
    }

    #[test]
    fn private_and_reserved_addresses_arent_public() {
        for address in [
            "127.0.0.1",
            "10.1.2.3",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "0.0.0.0",
            "224.0.0.1",
            "255.255.255.255",
            "::1",
            "::",
            "::7f00:1",
            "::ffff:127.0.0.1",
            "::ffff:0:a00:1",
            "::ffff:0:808:808",
            "64:ff9b::a00:1",
            "64:ff9b:1::1",
            "fc00::1",
            "fe80::1",
            "fec0::1",
            "ff02::1",
            "2001:db8::1",
        ] {
            assert!(!is_public(address.parse().unwrap()), "{address} is public");
        }

        for address in ["8.8.8.8", "1.1.1.1", "2606:4700::1111", "64:ff9b::808:808"] {
            assert!(
                is_public(address.parse().unwrap()),
                "{address} isn't public"
            );
        }
    }

    #[tokio::test]
    async fn hosts_that_point_inward_count_however_theyre_written() {
        // As a resolver would answer, without asking any DNS.
        let resolve = async |host: &str| -> Vec<IpAddr> {
            match host {
                "idp.example.com" => vec!["93.184.216.34".parse().unwrap()],
                "metadata.example.com" => vec!["169.254.169.254".parse().unwrap()],
                "split.example.com" => {
                    vec!["93.184.216.34".parse().unwrap(), "::1".parse().unwrap()]
                }
                "intranet" => vec!["10.0.0.1".parse().unwrap()],
                _ => Vec::new(),
            }
        };
        let inward = async |url: &str| is_inward_with(url, resolve).await;

        for url in [
            "https://localhost/x",
            "https://api.localhost/x",
            "https://127.0.0.1/x",
            "https://2130706433/x",
            "https://0x7f.1/x",
            "https://[::1]/x",
            "https://169.254.169.254/latest",
            "https://10.0.0.%31/x",
            "https://intranet/x",
            "https://[::ffff:0:a00:1]/x",
            // A name that resolves inward, by any of its addresses.
            "https://metadata.example.com/x",
            "https://split.example.com/x",
            // One without a dot that resolves to nothing.
            "https://nowhere/x",
        ] {
            assert!(inward(url).await, "{url} isn't inward");
        }

        assert!(!inward("https://8.8.8.8/x").await);
        assert!(!inward("https://idp.example.com/x").await);
        // A name with a dot that doesn't resolve fails when it's fetched.
        assert!(!inward("https://nothing-here.example/x").await);
    }

    #[tokio::test]
    async fn an_inward_url_gets_no_client() {
        let resolve = async |host: &str| -> Vec<IpAddr> {
            match host {
                "metadata.example.com" => vec!["169.254.169.254".parse().unwrap()],
                "idp.example.com" => vec!["93.184.216.34".parse().unwrap()],
                _ => Vec::new(),
            }
        };

        for url in [
            "https://127.0.0.1/keys",
            "https://10.0.0.1/keys",
            "https://metadata.example.com/keys",
        ] {
            assert!(
                public_http_with(url, resolve).await.is_none(),
                "{url} got a client"
            );
        }

        assert!(
            public_http_with("https://idp.example.com/keys", resolve)
                .await
                .is_some()
        );
    }

    #[tokio::test]
    async fn a_name_is_looked_up_once_and_held_to_what_it_answered() {
        // A name that answers with a public address for the check, and with
        // this machine for any lookup after it.
        let lookups = std::cell::Cell::new(0);
        let rebinding = async |_: &str| -> Vec<IpAddr> {
            lookups.set(lookups.get() + 1);

            if lookups.get() == 1 {
                vec!["93.184.216.34".parse().unwrap()]
            } else {
                vec!["127.0.0.1".parse().unwrap()]
            }
        };

        assert_eq!(
            public_addresses_with("https://idp.example.com/keys", rebinding).await,
            Some(vec!["93.184.216.34".parse::<IpAddr>().unwrap()])
        );
        assert_eq!(lookups.get(), 1);

        // An IP address isn't looked up, and a name with a dot that didn't
        // resolve is held to no addresses at all.
        assert_eq!(
            public_addresses_with("https://8.8.8.8/keys", async |_: &str| unreachable!()).await,
            Some(Vec::new())
        );
        assert_eq!(
            public_addresses_with("https://nothing-here.example/x", async |_: &str| Vec::new())
                .await,
            Some(Vec::new())
        );
    }

    fn app() -> laravel::Application {
        laravel::Application::configure()
            .for_testing(env!("CARGO_MANIFEST_DIR"))
            .create()
    }

    /// A server on this machine that answers every request with an empty
    /// JSON object, and counts them.
    fn serve() -> (u16, Arc<AtomicUsize>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("a port");
        let port = listener.local_addr().expect("its address").port();
        let reached = Arc::new(AtomicUsize::new(0));
        let seen = reached.clone();

        std::thread::spawn(move || {
            for mut stream in listener.incoming().flatten() {
                let mut reader = BufReader::new(stream.try_clone().expect("the stream"));
                let mut line = String::new();
                while reader.read_line(&mut line).is_ok_and(|read| read > 2) {
                    line.clear();
                }
                seen.fetch_add(1, Ordering::SeqCst);
                let _ = stream.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
                );
            }
        });

        (port, reached)
    }

    #[laravel::test(app = app)]
    async fn a_pinned_client_connects_only_to_the_addresses_it_was_given(
        _app: laravel::Application,
    ) {
        // No DNS answers for `.invalid`, so only the pin reaches the server.
        let (port, reached) = serve();
        let response = pinned(
            http(),
            "idp.keyring.invalid",
            &["127.0.0.1".parse().unwrap()],
        )
        .get(format!("http://idp.keyring.invalid:{port}/keys"))
        .send()
        .await
        .expect("the pinned address");
        assert!(response.successful());
        assert_eq!(reached.load(Ordering::SeqCst), 1);

        // `localhost` would resolve to the server, but held to no addresses
        // the client connects nowhere rather than looking it up again.
        let (port, reached) = serve();
        let refused = pinned(http(), "localhost", &[])
            .get(format!("http://localhost:{port}/keys"))
            .send()
            .await;
        assert!(refused.is_err());
        assert_eq!(reached.load(Ordering::SeqCst), 0);
    }
}
