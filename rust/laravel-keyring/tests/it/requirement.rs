//! The public `Requirement` builder, as the PHP package's `Requirement`
//! offers it: checking what was proved against a requirement, the
//! `Assurance` levels, and `Assurance::of()`.

use laravel_keyring::{Assurance, Category, Requirement, Verification};

/// A verification of `factor` as Keyring makes one: proved at 1000.
fn proved(factor: &str) -> Verification {
    Verification {
        factor: factor.to_owned(),
        authenticator: None,
        user_verified: false,
        at: 1_000,
        categories: Vec::new(),
        authenticated_at: None,
        provider_amr: Vec::new(),
        provider_acr: None,
        phishing_resistant: matches!(factor, "passkey" | "security-key"),
        device_bound: false,
        attested: false,
        signs_in: false,
    }
}

/// An emailed code that signed in (`EmailCodes::as_sign_in()`): an address
/// proved, and no factor.
fn signed_in_by_email() -> Verification {
    Verification {
        categories: vec!["address"],
        signs_in: true,
        ..proved("email-code")
    }
}

#[test]
fn an_email_sign_in_alone_is_the_one_factor_aal1_asks() {
    assert!(Requirement::aal1().is_met_by(&[signed_in_by_email()]));
    assert!(!Requirement::aal2().is_met_by(&[signed_in_by_email()]));
}

#[test]
fn beside_a_factor_an_email_sign_in_adds_nothing() {
    let totp = Verification {
        categories: vec!["possession"],
        ..proved("totp")
    };

    assert!(!Requirement::aal2().is_met_by(&[signed_in_by_email(), totp.clone()]));
    assert!(Requirement::aal1().is_met_by(&[signed_in_by_email(), totp]));
}

#[test]
fn an_email_sign_in_progresses_only_where_it_would_be_the_one_factor() {
    assert!(Requirement::aal1().would_progress(&[], &signed_in_by_email()));
    assert!(!Requirement::aal1().would_progress(&[proved("password")], &signed_in_by_email()));
}

#[test]
fn an_email_sign_in_never_stands_in_for_a_factor_the_user_has_besides_a_password() {
    let totp = Verification {
        categories: vec!["possession"],
        ..proved("totp")
    };
    let password = Verification {
        categories: vec!["knowledge"],
        ..proved("password")
    };

    for policy in [
        Requirement::factors(2).if_enrolled(),
        Requirement::steps(2).if_enrolled(),
        Requirement::aal2().if_enrolled(),
    ] {
        let limited = policy.limited_to(&[signed_in_by_email(), totp.clone()]);

        assert!(!limited.is_met_by(&[signed_in_by_email()]), "{policy:?}");
        assert!(
            limited.is_met_by(&[signed_in_by_email(), totp.clone()]),
            "{policy:?}"
        );
    }

    // In place of a password, which the inbox could reset, it still signs in alone.
    assert!(
        Requirement::factors(2)
            .if_enrolled()
            .limited_to(&[signed_in_by_email(), password])
            .is_met_by(&[signed_in_by_email()])
    );
    assert!(
        Requirement::factors(2)
            .if_enrolled()
            .limited_to(&[signed_in_by_email()])
            .is_met_by(&[signed_in_by_email()])
    );
}

/// A passkey that verified the user: something they have and are.
fn passkey_verified() -> Verification {
    Verification {
        user_verified: true,
        ..proved("passkey")
    }
}

fn device_bound_key() -> Verification {
    Verification {
        device_bound: true,
        ..passkey_verified()
    }
}

#[test]
fn an_email_sign_in_with_a_user_verified_passkey_is_aal2_and_with_an_app_aal1() {
    let totp = Verification {
        categories: vec!["possession"],
        ..proved("totp")
    };

    assert_eq!(Assurance::of(&[signed_in_by_email()]), Assurance::Aal1);
    assert_eq!(
        Assurance::of(&[signed_in_by_email(), totp]),
        Assurance::Aal1
    );
    assert_eq!(
        Assurance::of(&[signed_in_by_email(), passkey_verified()]),
        Assurance::Aal2
    );
}

#[test]
fn a_verification_counts_for_the_categories_it_names() {
    // As the PHP package's `Verification::$categories`: what was recorded,
    // and the factor's own only when it names none.
    let recorded_as_knowledge = Verification {
        categories: vec!["knowledge"],
        ..proved("totp")
    };

    assert!(Requirement::aal2().is_met_by(&[proved("password"), proved("totp")]));
    assert!(!Requirement::aal2().is_met_by(&[proved("password"), recorded_as_knowledge]));
    assert!(Requirement::aal2().is_met_by(&[Verification {
        categories: vec!["possession", "inherence"],
        ..proved("my-factor")
    }]));
}

#[test]
fn factors_counts_kinds_of_factor_and_needs_nothing_the_user_has() {
    let password = proved("password");
    let passkey = passkey_verified();

    assert!(Requirement::factors(2).is_met_by(&[password.clone(), passkey.clone()]));
    // A passkey that verified the user is two kinds at once.
    assert!(Requirement::factors(2).is_met_by(std::slice::from_ref(&passkey)));
    assert!(Requirement::factors(3).is_met_by(&[password.clone(), passkey]));
    assert!(!Requirement::factors(2).is_met_by(std::slice::from_ref(&password)));
    // At least one, as the PHP package's `max(1, $count)`.
    assert_eq!(Requirement::factors(0), Requirement::factors(1));
    assert_eq!(Requirement::factors(1), Requirement::aal1());
}

#[test]
fn for_level_is_each_levels_requirement() {
    assert_eq!(Requirement::for_level(Assurance::None), Requirement::aal1());
    assert_eq!(Requirement::for_level(Assurance::Aal1), Requirement::aal1());
    assert_eq!(Requirement::for_level(Assurance::Aal2), Requirement::aal2());
    assert_eq!(Requirement::for_level(Assurance::Aal3), Requirement::aal3());
    assert_eq!(Requirement::for_level(2), Requirement::aal2());
}

#[test]
fn named_reads_middleware_parameters() -> laravel::Result<()> {
    assert_eq!(Requirement::named("aal2", &[])?, Requirement::aal2());
    assert_eq!(
        Requirement::named("AAL2", &["Device-Bound"])?,
        Requirement::aal2().device_bound()
    );
    assert_eq!(
        Requirement::named("aal1", &["phishing-resistant"])?,
        Requirement::aal1().phishing_resistant()
    );

    assert!(Requirement::named("aal4", &[]).is_err());
    assert!(Requirement::named("aal2", &["fast"]).is_err());

    Ok(())
}

#[test]
fn including_asks_for_a_kind_of_factor_among_what_was_proved() {
    let knowing = Requirement::aal2().including(&[Category::Knowledge]);

    // Something the user has and is, but nothing they know.
    assert!(Requirement::aal2().is_met_by(&[proved("totp"), passkey_verified()]));
    assert!(!knowing.is_met_by(&[proved("totp"), passkey_verified()]));
    assert!(knowing.is_met_by(&[proved("password"), proved("totp")]));

    // Something the user has is what `including_possession()` asks.
    assert_eq!(
        Requirement::factors(2).including(&[Category::Possession]),
        Requirement::factors(2).including_possession()
    );
    assert_eq!(
        Requirement::factors(2).including_possession(),
        Requirement::aal2()
    );
}

#[test]
fn would_progress_offers_only_what_brings_it_closer() {
    let totp = [proved("totp")];

    // Another kind of factor helps.
    assert!(Requirement::aal2().would_progress(&totp, &proved("password")));
    assert!(Requirement::aal2().would_progress(&totp, &passkey_verified()));
    // The same kind again doesn't.
    assert!(!Requirement::aal2().would_progress(&totp, &proved("passkey")));

    // Asked for something the user knows, a passkey would fill the last
    // place and leave no room for it.
    let knowing = Requirement::aal2().including(&[Category::Knowledge]);
    assert!(knowing.would_progress(&totp, &proved("password")));
    assert!(!knowing.would_progress(&totp, &passkey_verified()));
}

#[test]
fn recovery_codes_count_when_already_proved_and_without_recovery_codes_differs() {
    let recovery = [proved("recovery")];

    assert_ne!(
        Requirement::aal1(),
        Requirement::aal1().without_recovery_codes()
    );
    assert!(Requirement::aal1().is_met_by(&recovery));
    assert!(
        Requirement::aal1()
            .without_recovery_codes()
            .is_met_by(&recovery)
    );
}

#[test]
fn accepting_instead_takes_a_factor_in_place_of_the_key() {
    let lost_key = [proved("password"), proved("recovery")];
    let asked = Requirement::aal2().phishing_resistant();

    assert!(!asked.is_met_by(&lost_key));
    assert!(
        asked
            .clone()
            .accepting_instead(["recovery"])
            .is_met_by(&lost_key)
    );
    assert!(
        !asked
            .accepting_instead(["recovery"])
            .is_met_by(&[proved("password"), proved("totp")])
    );
}

#[test]
fn without_downgrades_asks_for_the_key_and_takes_what_no_downgrade_named() {
    let requirement = Requirement::aal2()
        .no_downgrade(&["recovery"])
        .without_downgrades();

    assert!(!requirement.is_met_by(&[proved("password"), proved("totp")]));
    assert!(requirement.is_met_by(&[proved("password"), proved("recovery")]));
    assert!(requirement.is_met_by(&[passkey_verified()]));
    assert_eq!(
        requirement,
        Requirement::aal2()
            .no_downgrade(&["recovery"])
            .phishing_resistant()
            .accepting_instead(["recovery"])
    );
}

#[test]
fn freshly_proved_counts_nothing_that_cant_say_when() {
    // A sign in at a provider that never said when the user signed in.
    let unknown = [Verification {
        authenticated_at: Some(Verification::UNKNOWN),
        ..proved("sso")
    }];

    assert!(Requirement::aal1().is_met_by(&unknown));
    assert!(!Requirement::aal1().freshly_proved().is_met_by(&unknown));
    assert!(
        Requirement::aal1()
            .freshly_proved()
            .is_met_by(&[proved("password")])
    );
}

#[test]
fn limited_to_keeps_what_the_user_can_give() {
    let password = [proved("password")];

    assert!(!Requirement::aal2().is_met_by(&password));

    let limited = Requirement::aal2().limited_to(&password);
    assert!(limited.is_met_by(&password));
    assert_eq!(limited, Requirement::aal1());

    // A key that can't leave its device is only asked for when they have
    // one.
    let bound = Requirement::aal2().device_bound();
    assert!(
        bound
            .limited_to(&[proved("password"), proved("totp")])
            .is_met_by(&[proved("password"), proved("totp")])
    );
    assert!(
        !bound
            .limited_to(&[proved("password"), device_bound_key()])
            .is_met_by(&[proved("password"), proved("totp")])
    );
}

#[test]
fn at_least_is_the_stricter_of_two() {
    let both = Requirement::aal1().at_least(&Requirement::aal2().phishing_resistant());

    assert!(!both.is_met_by(&[proved("password"), proved("totp")]));
    assert!(both.is_met_by(&[proved("password"), passkey_verified()]));
    assert_eq!(both, Requirement::aal2().phishing_resistant());

    let knowing = Requirement::aal1()
        .including(&[Category::Knowledge])
        .at_least(&Requirement::aal2());
    assert!(!knowing.is_met_by(&[proved("totp"), passkey_verified()]));
}

#[test]
fn assurance_of_is_the_highest_level_reached() {
    assert_eq!(Assurance::of(&[]), Assurance::None);
    assert_eq!(Assurance::of(&[proved("password")]), Assurance::Aal1);
    assert_eq!(
        Assurance::of(&[proved("password"), proved("totp")]),
        Assurance::Aal2
    );
    // An emailed code isn't a factor.
    assert_eq!(
        Assurance::of(&[proved("password"), proved("email-code")]),
        Assurance::Aal1
    );
    assert_eq!(
        Assurance::of(&[Verification {
            attested: true,
            ..device_bound_key()
        }]),
        Assurance::Aal3
    );
}

#[test]
fn assurance_levels_compare_and_go_by_name() -> laravel::Result<()> {
    assert!(Assurance::Aal2.at_least(Assurance::Aal1));
    assert!(Assurance::Aal2.at_least(Assurance::Aal2));
    assert!(!Assurance::Aal1.at_least(Assurance::Aal2));

    assert_eq!(Assurance::from_name("AAL2")?, Assurance::Aal2);
    assert_eq!(Assurance::from_name("none")?, Assurance::None);
    assert!(Assurance::from_name("aal4").is_err());

    assert_eq!(Assurance::Aal3.value(), 3);
    assert_eq!(Assurance::from(1), Assurance::Aal1);
    assert_eq!(Assurance::Aal2.to_string(), "AAL2");

    Ok(())
}
