#![allow(dead_code)]

use std::borrow::Cow;

use laravel::auth::{Authenticatable, Authenticated, RememberToken};
use laravel::foundation::ApplicationBuilder;
use laravel::hash::{Password, PasswordHash};
use laravel::model::{self, create, model};
use laravel::prelude::*;
use laravel::testing::MakesHttpRequests;
use laravel::time::Timestamp;
use laravel_jwt_auth::http::{Authenticate, AuthenticateAndRenew, Check, RefreshToken};
use laravel_jwt_auth::{Claims, JwtAuthServiceProvider, JwtConfig, JwtGuard, JwtSubject, authenticate};
use serde_json::{Value, json};

/// The secret the tests sign with: 64 characters, as `jwt:secret` generates.
pub const SECRET: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

#[model]
#[derive(Authenticatable)]
pub struct User {
    pub id: i64,
    pub name: String,
    pub email: String,
    #[serde(skip)]
    pub password: PasswordHash,
    #[serde(skip)]
    pub remember_token: Option<RememberToken>,
    pub created_at: Option<Timestamp>,
    pub updated_at: Option<Timestamp>,
}

impl JwtSubject for User {
    fn get_jwt_custom_claims(&self) -> Claims {
        Claims::from([("email".to_owned(), Value::from(self.email.clone()))])
    }

    fn jwt_subject_model() -> Cow<'static, str> {
        Cow::Borrowed("App\\Models\\User")
    }
}

#[model]
pub struct Team {
    pub id: i64,
    pub name: String,
    pub created_at: Option<Timestamp>,
    pub updated_at: Option<Timestamp>,
}

impl Authenticatable for Team {
    type Id = i64;

    fn auth_id(&self) -> i64 {
        self.id
    }

    fn auth_password(&self) -> Option<&PasswordHash> {
        None
    }

    fn remember_token(&self) -> Option<&str> {
        None
    }
}

impl JwtSubject for Team {}

/// The teams, found by ID, for the `Team` guard.
pub struct Teams;

impl laravel::auth::UserProvider for Teams {
    type User = Team;

    async fn find(&self, id: &i64) -> laravel::Result<Option<Team>> {
        Team::find(*id).await
    }

    async fn find_for_login(&self, name: &str) -> laravel::Result<Option<Team>> {
        Team::first_where(Team::name.eq(name)).await
    }

    async fn update_password(&self, _: &Team, _: &PasswordHash) -> laravel::Result<()> {
        Ok(())
    }

    async fn update_remember_token(&self, _: &Team, _: &str) -> laravel::Result<()> {
        Ok(())
    }
}

#[laravel::input]
#[validate(anyone)]
pub struct Login {
    pub email: String,
    pub password: Password,
}

/// The `AuthController::login` of jwt-auth's quick start.
pub async fn login(guard: JwtGuard<User>, Valid(form): Valid<Login>) -> laravel::Result<Response> {
    let Some(token) = guard.attempt(&form.email, &form.password).await? else {
        return Ok(Response::new(Json(json!({ "error": "Unauthorized" }))).with_status(401));
    };

    Ok(Response::new(Json(json!({
        "access_token": token,
        "token_type": "bearer",
        "expires_in": guard.factory().get_ttl().unwrap_or_default() * 60,
    }))))
}

pub async fn me(user: Authenticated<User>) -> String {
    user.email.clone()
}

pub async fn logout(guard: JwtGuard<User>) -> laravel::Result<&'static str> {
    guard.logout(false).await?;

    Ok("Successfully logged out")
}

pub async fn refresh(guard: JwtGuard<User>) -> laravel::Result<String> {
    guard.refresh(false, false).await
}

pub async fn refresh_resetting_claims(guard: JwtGuard<User>) -> laravel::Result<String> {
    guard.refresh(false, true).await
}

pub async fn payload(guard: JwtGuard<User>) -> laravel::Result<Json<Value>> {
    Ok(Json(Value::Object(guard.payload().await?.to_array())))
}

pub async fn check(guard: JwtGuard<User>) -> laravel::Result<String> {
    Ok(match guard.user().await? {
        Some(user) => user.email,
        None => "guest".to_owned(),
    })
}

/// The guard from the request, so the body's `token` field counts.
pub async fn from_body(request: Request) -> laravel::Result<String> {
    let guard = JwtGuard::<User>::of(&request).await?;

    Ok(guard
        .user()
        .await?
        .map_or_else(|| "guest".to_owned(), |user| user.email))
}

laravel::db::migrations!(fn migrations = "tests/database/migrations");

pub fn configure() -> ApplicationBuilder {
    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_envs([
            ("DATABASE_URL", "sqlite::memory:"),
            ("APP_URL", "http://localhost"),
            ("JWT_SECRET", SECRET),
        ])
        .with_providers(|providers| {
            providers.add(
                JwtAuthServiceProvider::new()
                    .guard::<model::Users<User>>()
                    .guard::<Teams>(),
            );
        })
        .with_services(|services| {
            services.singleton(async |_| Ok(Teams));
        })
        .with_routing(|routing, _| {
            routing.api(|route| {
                route.prefix("/auth").group(|route| {
                    route.post("/login", login);
                    route.post("/logout", logout).middleware(authenticate::<User>());
                    route.post("/refresh", refresh);
                    route.get("/me", me).middleware(authenticate::<User>());
                    route.get("/payload", payload);
                });

                route.get("/jwt/me", me).middleware(Authenticate::<User>::new());
                route.get("/jwt/check", check).middleware(Check::<User>::new());
                route.get("/jwt/refresh", check).middleware(RefreshToken::<User>::new());
                route
                    .get("/jwt/renew", me)
                    .middleware(AuthenticateAndRenew::<User>::new());
                route.get("/check", check);
                route.post("/body", from_body);
                route.get("/route/{token}", check);
                route
                    .get("/team", async |team: Authenticated<Team>| team.name.clone())
                    .middleware(authenticate::<Team>());
                route
                    .get("/jwt/team", async |team: Authenticated<Team>| team.name.clone())
                    .middleware(Authenticate::<Team>::new());
                route
                    .get("/jwt/team/check", async |guard: JwtGuard<Team>| {
                        // The user the middleware authenticated, without reading the token again...
                        guard.get_user().map_or_else(|| "guest".to_owned(), |team| team.name)
                    })
                    .middleware(Check::<Team>::new());
                route
                    .get("/jwt/team/renew", async |team: Authenticated<Team>| team.name.clone())
                    .middleware(AuthenticateAndRenew::<Team>::new());
                route.post("/auth/refresh/reset", refresh_resetting_claims);
            });
        })
        .with_migrations(migrations())
        .refresh_database()
}

pub fn create() -> Application {
    configure().create()
}

pub fn with_config(change: impl Fn(&mut JwtConfig) + Send + Sync + 'static) -> Application {
    configure()
        .with_config(move |config, _| change(config.section_mut::<JwtConfig>()))
        .create()
}

pub async fn create_user(email: &str) -> laravel::Result<User> {
    create!(User {
        name: "Taylor Otwell",
        email: email,
        password: "password",
    })
    .await
}

pub async fn create_team(name: &str) -> laravel::Result<Team> {
    create!(Team { name: name }).await
}

/// Logs the user in through the login route and returns the token.
pub async fn token_for(app: &Application, email: &str) -> String {
    let response = app
        .post("/api/auth/login")
        .json(json!({ "email": email, "password": "password" }))
        .await;
    response.assert_ok();

    response.json()["access_token"].as_str().expect("a token").to_owned()
}

/// The claims of a token, without verifying it.
pub fn claims(token: &str) -> Value {
    use base64::Engine;

    let payload = token.split('.').nth(1).expect("a payload segment");
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload)
        .expect("base64url");

    serde_json::from_slice(&bytes).expect("JSON claims")
}

/// Signs the claims with HS256 the way lcobucci/jwt does, without this crate: a token as a PHP
/// application issues it.
pub fn php_token(claims: &Value, secret: &str) -> String {
    use base64::Engine;
    use hmac::{Hmac, KeyInit, Mac};

    let encode = |bytes: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
    let header = encode(br#"{"typ":"JWT","alg":"HS256"}"#);
    let payload = encode(serde_json::to_string(claims).expect("JSON").as_bytes());
    let message = format!("{header}.{payload}");

    let mut mac = Hmac::<sha2::Sha256>::new_from_slice(secret.as_bytes()).expect("a key");
    mac.update(message.as_bytes());

    format!("{message}.{}", encode(&mac.finalize().into_bytes()))
}
