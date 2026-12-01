//! A made-up maker of security keys, for checking attestation: a root
//! certificate the application can trust, the attestation certificate it
//! signed for its keys, with that certificate's private key, and a root
//! that signed nothing here. Made with OpenSSL, good until 2125, for tests
//! alone.

/// The maker's root, as an application lists it in
/// `webauthn.attestation_roots`.
pub const ROOT: &str = "-----BEGIN CERTIFICATE-----\nMIIB5jCCAY2gAwIBAgIUSbWHCKS1ayJILC9a/nUoKLukOAgwCgYIKoZIzj0EAwIw\nQDELMAkGA1UEBhMCVVMxFTATBgNVBAoMDEtleXJpbmcgVGVzdDEaMBgGA1UEAwwR\nS2V5cmluZyBUZXN0IFJvb3QwIBcNMjYxMjAxMDAzNDI3WhgPMjEyNjExMDcwMDM0\nMjdaMEAxCzAJBgNVBAYTAlVTMRUwEwYDVQQKDAxLZXlyaW5nIFRlc3QxGjAYBgNV\nBAMMEUtleXJpbmcgVGVzdCBSb290MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE\n6sbKaG2iIGC+ivQBnan+9TiV5Eoi5z01vtObPEjfDQmsVS9QkxPE8ma/lWazMgmX\nYO6BDUxYRIei7OHhZBS1JaNjMGEwHQYDVR0OBBYEFFQpjSojgnPw/Im2bhyvk+e3\nBQ2PMB8GA1UdIwQYMBaAFFQpjSojgnPw/Im2bhyvk+e3BQ2PMA8GA1UdEwEB/wQF\nMAMBAf8wDgYDVR0PAQH/BAQDAgEGMAoGCCqGSM49BAMCA0cAMEQCIHLBvX/M3oI/\npvzUkPPlfZFPdUIzXGPlhkYUUOVT815zAiAzrsLkTrPcFcpXYxjtEc8uq7fTSAtT\npfK0Km7RyFT/jA==\n-----END CERTIFICATE-----";

/// A root nothing here chains to.
pub const OTHER_ROOT: &str = "-----BEGIN CERTIFICATE-----\nMIIB5TCCAY2gAwIBAgIUVlxdtj33U7YMuuihkDNj5y2nQuwwCgYIKoZIzj0EAwIw\nQDELMAkGA1UEBhMCVVMxFTATBgNVBAoMDFNvbWVvbmUgRWxzZTEaMBgGA1UEAwwR\nU29tZW9uZSBFbHNlIFJvb3QwIBcNMjYxMjAxMDAzNDM2WhgPMjEyNjExMDcwMDM0\nMzZaMEAxCzAJBgNVBAYTAlVTMRUwEwYDVQQKDAxTb21lb25lIEVsc2UxGjAYBgNV\nBAMMEVNvbWVvbmUgRWxzZSBSb290MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE\n4Coyb58mFnASXhRPiwVI5jGD6DRFpa6YKqV0bnD5UAhnLXHX00PMCt1ivECUtgjx\nSTM+Muv3Y8inBBp2+5hRCaNjMGEwHQYDVR0OBBYEFBJpaoWWdkEC+P0yGrnTjliH\nTdNxMB8GA1UdIwQYMBaAFBJpaoWWdkEC+P0yGrnTjliHTdNxMA8GA1UdEwEB/wQF\nMAMBAf8wDgYDVR0PAQH/BAQDAgEGMAoGCCqGSM49BAMCA0YAMEMCIBAt4o5QUiMj\nbD5Z/Zz9uW/sEkIntRDHrN8V+RTaR6UkAh9g7g+hB5xEeeAs25Mf8S6DYOc7keAR\na1XNtsDr36Am\n-----END CERTIFICATE-----";

/// The attestation certificate the root signed, DER encoded, as base64:
/// C=US, O=Keyring Test, OU=Authenticator Attestation, CN=Keyring Test Key.
pub const LEAF: &str = "MIIB9zCCAZ2gAwIBAgIUXT2G3CnRXhAuAZhTRK+4jrH2s20wCgYIKoZIzj0EAwIwQDELMAkGA1UEBhMCVVMxFTATBgNVBAoMDEtleXJpbmcgVGVzdDEaMBgGA1UEAwwRS2V5cmluZyBUZXN0IFJvb3QwIBcNMjYxMjAxMDAzNDI3WhgPMjEyNjExMDcwMDM0MjdaMGMxCzAJBgNVBAYTAlVTMRUwEwYDVQQKDAxLZXlyaW5nIFRlc3QxIjAgBgNVBAsMGUF1dGhlbnRpY2F0b3IgQXR0ZXN0YXRpb24xGTAXBgNVBAMMEEtleXJpbmcgVGVzdCBLZXkwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAAQGd6dIaeXYv2aB3xhXQKw/2Jc4VQM0VhAStCCnApttpMKbo0+ORW0SPAWp3PLWrATx0QC+kBNLYIH6Z+X4lWvlo1AwTjAMBgNVHRMBAf8EAjAAMB0GA1UdDgQWBBSrvhx39qIpnq6onDiWnOVA7+OGmjAfBgNVHSMEGDAWgBRUKY0qI4Jz8PyJtm4cr5PntwUNjzAKBggqhkjOPQQDAgNIADBFAiEAjpApVPXWNVvKbJU20JtNzqmbj3FXs85Fhh6JOgEkupICIFX6hIlX09p75EL6nxYeG4t2onrQ10uh7kQCPdg9Hlit";

/// The attestation certificate's P-256 private key, as hex.
pub const LEAF_KEY: &str = "80c0532b107fe4b751b896351f8be9de5cd863534d8245ff32f7db8702dd85c7";

/// The model the keys say they are.
pub const AAGUID: &str = "2fc0579f-8113-47ea-b116-bb5a8db9202a";
