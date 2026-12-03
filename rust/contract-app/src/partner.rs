//! The contract app's own primary factor, `partner`, as the PHP app's
//! `Workbench\App\Factors\Partner`: it signs in whoever a partner's one-time
//! token names, as a partner service's callback would. The partner-token
//! test hook issues the tokens, and `POST /contract/partner/callback` signs
//! in with them from a route of the app's own. Its proof is who it found,
//! so it only ever starts a sign in.

use laravel::auth::{Auth, UserProvider};
use laravel::http::{IntoResponse, Json, Request, Response, StatusCode};
use laravel::routing::Router;
use laravel::session::Session;
use laravel::validation::InvalidInput;
use laravel_keyring::primary::{
    Authenticator, Category, Identified, IdentifiesUsers, Input, PrimaryFactor,
};
use laravel_keyring::sign_in::{self, SignInWith};
use serde_json::{Value, json};

use crate::users::{User, Users};

/// The factor's key, as the routes name it.
pub const KEY: &str = "partner";

/// How long a token is good for.
const LASTS: std::time::Duration = std::time::Duration::from_secs(600);

pub struct Partner;

impl IdentifiesUsers<User> for Partner {
    /// Whoever the token names, once: it's spent as it's read. Validated as
    /// the PHP app's `identificationRules()` validate it.
    async fn identify(
        &self,
        _request: &Request,
        input: &Input,
    ) -> laravel::Result<Option<Identified<User>>> {
        let token = match input.get("token") {
            None | Some(Value::Null) => {
                return Err(InvalidInput::new()
                    .with("token", "The token field is required.")
                    .into());
            }
            Some(Value::String(token)) if token.is_empty() => {
                return Err(InvalidInput::new()
                    .with("token", "The token field is required.")
                    .into());
            }
            Some(Value::String(token)) if token.chars().count() > 255 => {
                return Err(InvalidInput::new()
                    .with(
                        "token",
                        "The token field must not be greater than 255 characters.",
                    )
                    .into());
            }
            Some(Value::String(token)) => token,
            Some(_) => {
                return Err(InvalidInput::new()
                    .with("token", "The token field must be a string.")
                    .into());
            }
        };

        let Some(id) = laravel::cache::pull::<i64>(&cache_key(token)).await? else {
            return Ok(None);
        };

        Ok(Users.find(&id).await?.map(Identified::new))
    }

    async fn verify(
        &self,
        _user: &User,
        _authenticator: &Authenticator,
        _request: &Request,
        _input: &Input,
    ) -> laravel::Result<bool> {
        Ok(true)
    }
}

/// The factor, as the provider is given it.
pub fn factor() -> PrimaryFactor<User> {
    PrimaryFactor::new(KEY, "Partner", Partner)
        .categories([Category::Knowledge])
        .identified_by(["token"])
}

/// Where a token is kept, in the cache.
fn cache_key(token: &str) -> String {
    format!("contract:partner:{token}")
}

pub fn routes(route: &mut Router) {
    route.post("/contract/partner/callback", callback);
}

/// `POST /contract/partner/callback`: a partner's callback of the app's
/// own, signing in with the `partner` factor through Keyring's pipeline.
async fn callback(
    auth: Auth<User>,
    session: Session,
    request: Request,
) -> laravel::Result<Response> {
    sign_in::attempt(
        &auth,
        &session,
        &request,
        SignInWith::Factor(KEY.to_owned()),
    )
    .await
}

#[laravel::input]
struct Owner {
    email: Option<String>,
}

/// `POST /_keyring-test/partner-token`: a one-time token for the `partner`
/// factor, naming the user.
pub async fn issue(request: Request) -> laravel::Result<Response> {
    let input: Owner = request.parse()?;
    let Some(email) = input.email.map(|email| email.to_lowercase()) else {
        return Err(InvalidInput::new()
            .with("email", "The email field is required.")
            .into());
    };
    let Some(user) = Users.find_for_login(&email).await? else {
        return Ok(
            Response::new(Json(json!({ "message": "Nobody has that address." })))
                .with_status(StatusCode::NOT_FOUND),
        );
    };

    let token = laravel::str::random(40);
    laravel::cache::put(&cache_key(&token), user.id, LASTS).await?;

    Ok(Json(json!({ "token": token }))
        .into_response()
        .with_status(StatusCode::CREATED))
}
