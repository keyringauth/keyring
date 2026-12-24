//! The user IDs Keyring can store.

/// A user ID Keyring can keep in its tables: an integer.
///
/// The `authenticatable_id` columns are unsigned big integers, as the PHP
/// package's `morphs()` makes them by default, so users with UUID or ULID
/// keys aren't supported yet. The PHP package supports them after
/// `Schema::morphUsingUlids()`; this crate's migrations would need the same
/// choice first. `keyring_sessions.user_id` is text, and holds the ID as
/// its digits.
///
/// Implemented for the integer types an `Authenticatable::Id` is likely to
/// be. It's sealed: an ID of another type can't be stored.
pub trait IntegerId: sealed::Sealed {
    /// The ID as the database binds it. Fails for a `u64` past `i64::MAX`,
    /// which no column can hold.
    fn to_i64(&self) -> laravel::Result<i64>;

    /// The ID a table holds, as the user's ID type. Fails for one the type
    /// can't hold, which no user of it can have.
    fn from_i64(id: i64) -> laravel::Result<Self>
    where
        Self: Sized;
}

mod sealed {
    pub trait Sealed {}
}

macro_rules! integer_id {
    ($($type:ty),+) => { $(
        impl sealed::Sealed for $type {}

        impl IntegerId for $type {
            fn to_i64(&self) -> laravel::Result<i64> {
                i64::try_from(*self).map_err(|_| {
                    laravel::Error::msg(format!("the user ID {self} is too large for Keyring's tables"))
                })
            }

            fn from_i64(id: i64) -> laravel::Result<Self> {
                <$type>::try_from(id).map_err(|_| {
                    laravel::Error::msg(format!("the stored user ID {id} doesn't fit the user's ID type"))
                })
            }
        }
    )+ };
}

integer_id!(i32, i64, u32, u64);

type Found<U> =
    std::pin::Pin<Box<dyn std::future::Future<Output = laravel::Result<Option<U>>> + Send>>;

/// Finds the users of one provider by ID, set as the provider is added, so
/// a function that takes only the user can read it again as it's stored.
pub(crate) struct Find<U: laravel::auth::Authenticatable>(
    std::sync::Arc<dyn Fn(U::Id) -> Found<U> + Send + Sync>,
);

impl<U: laravel::auth::Authenticatable> Find<U> {
    pub(crate) fn of<P>() -> Self
    where
        P: laravel::auth::UserProvider<User = U>,
    {
        Self(std::sync::Arc::new(|id: U::Id| {
            Box::pin(async move {
                let users = laravel::container::resolve::<P>().await?;

                users.find(&id).await
            })
        }))
    }
}

/// The user as it's stored now, through the provider Keyring was added
/// with. `None` for one the provider doesn't find. `what` names the caller
/// for the error when Keyring's service provider wasn't added.
pub(crate) async fn stored<U>(user: &U, what: &str) -> laravel::Result<Option<U>>
where
    U: laravel::auth::Authenticatable,
{
    let find = laravel::config()
        .get::<Find<U>>()
        .map(|find| std::sync::Arc::clone(&find.0))
        .ok_or_else(|| {
            laravel::Error::msg(format!(
                "{what} needs KeyringServiceProvider added for this user type"
            ))
        })?;

    find(user.auth_id()).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn integer_ids_bind_as_i64() {
        assert_eq!(7_i32.to_i64().unwrap(), 7);
        assert_eq!(7_u64.to_i64().unwrap(), 7);
        assert!(u64::MAX.to_i64().is_err());
        assert_eq!(u32::from_i64(7).unwrap(), 7);
        assert!(u32::from_i64(-1).is_err());
    }

    /// A user of the test's own, whose provider was never added.
    #[derive(Clone)]
    struct Stranger;

    impl laravel::auth::Authenticatable for Stranger {
        type Id = i64;

        fn auth_id(&self) -> i64 {
            1
        }

        fn auth_password(&self) -> Option<&laravel::hash::PasswordHash> {
            None
        }

        fn remember_token(&self) -> Option<&str> {
            None
        }
    }

    fn without_keyring() -> laravel::Application {
        laravel::Application::configure()
            .for_testing(env!("CARGO_MANIFEST_DIR"))
            .create()
    }

    #[laravel::test(app = without_keyring)]
    async fn finding_a_user_without_the_provider_says_what_it_needs(_app: laravel::Application) {
        let error = stored(&Stranger, "link_new_account()")
            .await
            .err()
            .expect("an error");

        assert_eq!(
            error.to_string(),
            "link_new_account() needs KeyringServiceProvider added for this user type"
        );
    }
}
