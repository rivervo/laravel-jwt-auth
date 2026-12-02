# JWT Auth for Laravel Rust

`laravel-jwt-auth` is a port of [tymon/jwt-auth](https://github.com/tymondesigns/jwt-auth) to [Laravel Rust](https://crates.io/crates/laravel-rust). It authenticates API requests with JSON Web Tokens: users log in and get a signed token, send it back on every request, and can refresh it or log out, which blacklists it.

> [!NOTE]
> This is a community port maintained by [Rivervo](https://github.com/rivervo). It is not an official package of tymon/jwt-auth or its author. It follows jwt-auth **2.3.1**: the same configuration and environment variables, the same claims (`iss`, `iat`, `exp`, `nbf`, `sub`, `jti`, `prv`), the same refresh and blacklist rules, and the same error messages, with Rust naming. Tokens are signed with the [`jsonwebtoken`](https://crates.io/crates/jsonwebtoken) crate (12.0) and are interchangeable with tokens a PHP application using jwt-auth issues with the same secret or keys.

- [Installation](#installation)
- [Configuration](#configuration)
- [Quick start](#quick-start)
- [Guard methods](#guard-methods)
- [Middleware](#middleware)
- [Refreshing and the blacklist](#refreshing-and-the-blacklist)
- [Using tokens directly](#using-tokens-directly)
- [Where tokens are read from](#where-tokens-are-read-from)
- [Custom claims](#custom-claims)
- [Errors](#errors)
- [Sharing tokens with a PHP application](#sharing-tokens-with-a-php-application)
- [Differences from PHP](#differences-from-php)
- [License](#license)

## Installation

Add the crate to your application:

```shell
cargo add laravel-jwt-auth
```

Implement `JwtSubject` for your user model. The defaults are what most PHP models write for `getJWTIdentifier` and `getJWTCustomClaims`: the user's ID and no custom claims.

```rust
use laravel_jwt_auth::JwtSubject;

impl JwtSubject for User {}
```

Register the service provider in `src/app.rs` with the user provider the `jwt` guard finds users with, as `config/auth.php` gives the `api` guard `'driver' => 'jwt'` and the `users` provider:

```rust
use laravel::model;
use laravel_jwt_auth::JwtAuthServiceProvider;

Application::configure()
    .with_providers(|providers| {
        providers.add(JwtAuthServiceProvider::new().guard::<model::Users<User>>());
    })
```

Generate the secret that signs the tokens. `jwt:secret` writes `JWT_SECRET` to your `.env` file:

```shell
laravel jwt:secret
```

jwt-auth has no tables, so there's nothing to migrate. The blacklist lives in your default [cache store](https://github.com/laravel/rust-framework/blob/0.x/docs/cache.md), so use a store every server shares (`database` or `redis`) in production.

## Configuration

Every setting of `config/jwt.php` reads the same environment variable:

| Variable | Default | Meaning |
| --- | --- | --- |
| `JWT_SECRET` | — | The secret for `HS256`, `HS384`, and `HS512`. |
| `JWT_ALGO` | `HS256` | `HS256`, `HS384`, `HS512`, `RS256`, `RS384`, `RS512`, `ES256`, `ES384`, or `ES512`. |
| `JWT_PUBLIC_KEY` | — | The public key for `RS*` and `ES*`: PEM contents, or `file://path/to/public.pem`. |
| `JWT_PRIVATE_KEY` | — | The private key for `RS*` and `ES*`: PEM contents, or `file://path/to/private.pem`. |
| `JWT_PASSPHRASE` | — | The passphrase of an encrypted private key (`BEGIN ENCRYPTED PRIVATE KEY`). |
| `JWT_TTL` | `60` | Minutes a token is valid for. `null` issues tokens that never expire. |
| `JWT_REFRESH_TTL` | `20160` | Minutes, from the first login, within which a token can be refreshed. `null` for no limit. |
| `JWT_LEEWAY` | `0` | Seconds of clock skew allowed when checking `exp`, `nbf`, and `iat`. |
| `JWT_BLACKLIST_ENABLED` | `true` | Whether logging out and refreshing blacklist the old token. |
| `JWT_BLACKLIST_GRACE_PERIOD` | `0` | Seconds a blacklisted token keeps working, for concurrent requests. |

The options without a variable are fields of `JwtConfig`, which you change in `with_config` as you'd edit the published `config/jwt.php`:

```rust
use laravel_jwt_auth::JwtConfig;

Application::configure()
    .with_config(|config, _| {
        let jwt = config.section_mut::<JwtConfig>();
        jwt.required_claims = ["iss", "iat", "exp", "nbf", "sub", "jti"].map(str::to_owned).to_vec();
        jwt.persistent_claims = vec!["foo".to_owned()];
        jwt.lock_subject = true;
    })
```

When `JWT_TTL` is `null`, remove `exp` from `required_claims`, as jwt-auth's documentation says.

## Quick start

The `jwt` guard for the current request is `JwtGuard<User>`: what `auth('api')` returns in PHP. Take it as a handler argument. This is jwt-auth's `AuthController`:

```rust
use laravel::prelude::*;
use laravel::hash::Password;
use laravel_jwt_auth::{JwtGuard, authenticate};
use serde_json::{Value, json};

#[laravel::input]
#[validate(anyone)]
pub struct Login {
    email: String,
    password: Password,
}

pub async fn login(auth: JwtGuard<User>, Valid(form): Valid<Login>) -> laravel::Result<Response> {
    let Some(token) = auth.attempt(&form.email, &form.password).await? else {
        return Ok(Response::new(Json(json!({ "error": "Unauthorized" }))).with_status(401));
    };

    Ok(Response::new(respond_with_token(&auth, &token)))
}

pub async fn me(user: Authenticated<User>) -> Json<User> {
    Json(user.0)
}

pub async fn logout(auth: JwtGuard<User>) -> laravel::Result<Json<Value>> {
    auth.logout(false).await?;

    Ok(Json(json!({ "message": "Successfully logged out" })))
}

pub async fn refresh(auth: JwtGuard<User>) -> laravel::Result<Json<Value>> {
    let token = auth.refresh(false, false).await?;

    Ok(respond_with_token(&auth, &token))
}

fn respond_with_token(auth: &JwtGuard<User>, token: &str) -> Json<Value> {
    Json(json!({
        "access_token": token,
        "token_type": "bearer",
        "expires_in": auth.factory().get_ttl().unwrap_or_default() * 60,
    }))
}
```

Protect routes with `authenticate::<User>()`, the `auth:api` middleware:

```rust
routing.api(|route| {
    route.prefix("/auth").group(|route| {
        route.post("/login", auth::login);
        route.post("/refresh", auth::refresh);
        route.middleware(authenticate::<User>()).group(|route| {
            route.post("/logout", auth::logout);
            route.post("/me", auth::me);
        });
    });
});
```

Behind it, `Authenticated<User>`, `Auth<User>`, and `request.user()` give the token's user, as `auth()->user()` does.

Clients send the token in the `Authorization: Bearer` header. The guard also reads it, in this order, from the `token` query parameter, the `token` field of the body, a `{token}` route parameter, and the `token` cookie, as jwt-auth's parser chain does. As a handler argument the guard can't read the body (the body belongs to the last argument), so a handler that accepts the token in the body takes the `Request` and calls `JwtGuard::<User>::of(&request).await?`. jwt-auth's middleware read the body themselves.

## Guard methods

`JwtGuard` has `JWTGuard`'s methods, plus those it forwards to `JWT`:

| PHP | Rust |
| --- | --- |
| `attempt($credentials)` | `attempt(login, &password)` → `Option<String>` |
| `validate($credentials)` | `validate(login, &password)` → `bool` |
| `login($user)` | `login(&user)` → token |
| `logout($forceForever)` | `logout(force_forever)` |
| `refresh($forceForever, $resetClaims)` | `refresh(force_forever, reset_claims)` → token |
| `invalidate($forceForever)` | `invalidate(force_forever)` |
| `user()`, `userOrFail()`, `check()`, `guest()`, `id()` | the same, async |
| `tokenById($id)` | `token_by_id(&id)` → `Option<String>` |
| `once($credentials)`, `onceUsingId($id)`, `byId($id)` | `once(login, &password)`, `once_using_id(&id)`, `by_id(&id)` |
| `fromUser($user)` | `from_user(&user)` |
| `claims([...])` | `claims(Claims)`, before `login`, `attempt`, or `refresh` |
| `getPayload()`, `payload()` | `get_payload()`, `payload()` → `Payload` |
| `getClaim('sub')` | `get_claim("sub")` |
| `getToken()`, `setToken($token)`, `unsetToken()` | `get_token()`, `set_token(token)`, `unset_token()` |
| `setTTL($ttl)`, `factory()->getTTL()` | `set_ttl(Some(minutes))`, `factory().get_ttl()` |
| `getUser()`, `setUser($user)`, `hasUser()`, `getLastAttempted()` | `get_user()`, `set_user(user)`, `has_user()`, `get_last_attempted()` |
| `checkSubjectModel($model)` | `check_subject_model(model)` |
| `blacklist()` | `blacklist()` → `Blacklist` |

Add claims to a user's tokens with `get_jwt_custom_claims`, or to the next token with `claims`:

```rust
use laravel_jwt_auth::{Claims, JwtSubject};

impl JwtSubject for User {
    fn get_jwt_custom_claims(&self) -> Claims {
        Claims::from([("role".to_owned(), self.role.clone().into())])
    }
}

let token = auth.claims(Claims::from([("foo".to_owned(), "bar".into())])).login(&user)?;
```

`Payload` reads claims as jwt-auth's does: `payload.get("sub")`, `payload["exp"]`, `payload.to_array()`, `payload.has_key("prv")`, `payload.matches([("sub", json!(1))])`.

## Middleware

jwt-auth's route middleware are in `laravel_jwt_auth::http`, for the user type they authenticate:

| Alias in PHP | Rust | What it does |
| --- | --- | --- |
| `jwt.auth` | `Authenticate::<User>::new()` | Lets through only a valid token of an existing user. |
| `jwt.check` | `Check::<User>::new()` | Authenticates a valid token, and lets everyone through. |
| `jwt.refresh` | `RefreshToken::<User>::new()` | Refreshes the token before the handler, and returns the new one in the `Authorization` header. |
| `jwt.renew` | `AuthenticateAndRenew::<User>::new()` | `jwt.auth`, then refreshes the token and returns the new one in the `Authorization` header. |

Where `auth:api` answers a rejected request with Laravel's `401 Unauthenticated.`, these answer with a `401` carrying `WWW-Authenticate: jwt-auth` and the reason: `Token not provided`, `Token has expired`, `The token has been blacklisted`, `User not found`, and so on.

## Refreshing and the blacklist

`refresh` issues a new token and blacklists the current one. The new token keeps the first token's `iat`, so a token chain can be refreshed only within `JWT_REFRESH_TTL` of the first login, even after the tokens expired. Without `reset_claims`, the new token keeps every claim of the old one; with it, only `sub` and the `persistent_claims`.

Blacklisted tokens are kept in the default cache store under their `jti` until they can no longer be refreshed. `logout(true)` and `invalidate(true)` blacklist a token for good. `JWT_BLACKLIST_GRACE_PERIOD` keeps a blacklisted token working for a few seconds, for parallel requests that race a refresh.

## Using tokens directly

`JwtAuth` and `JwtFactory` are the `JWTAuth` and `JWTFactory` facades, for tokens without a guard:

```rust
use laravel_jwt_auth::{JwtAuth, JwtFactory};

// JWTAuth::parseToken()->getPayload()
let payload = JwtAuth::parse_token(&request)?.get_payload().await?;

// JWTAuth::claims(['role' => 'admin'])->fromUser($user)
let token = JwtAuth::new(&request).claims([("role", "admin")]).from_user(&user)?;

// JWTFactory::customClaims(['sub' => 'service'])->make(), then JWTAuth::encode($payload)
let payload = JwtFactory::new("https://example.com").custom_claims([("sub", "service")]).make()?;
let token = JwtAuth::encode(&payload)?;
```

`JwtAuth` also has `set_token`, `get_token`, `check`, `check_subject_model`, `refresh` and `invalidate`; `JwtAuth::with_issuer` makes one outside a request. The payload's getters are PHP's: `issuer()`, `issued_at()`, `expiration()`, `not_before()`, `subject()`, `jwt_id()` and `audience()`. `decode_token` verifies a token's signature alone, as the JWT provider's `decode`.

## Where tokens are read from

Tokens are read, in order, from the `Authorization: Bearer` header, the `token` query string parameter, the `token` input field, the `{token}` route parameter and the `token` cookie, as jwt-auth's parser chain does. Change the chain as `setChain`, `setKey`, `setHeaderName`, `setHeaderPrefix` and `addParser` do:

```rust
use laravel_jwt_auth::{JwtConfig, TokenParser};

Application::configure()
    .with_config(|config, _| {
        let parser = &mut config.section_mut::<JwtConfig>().parser;
        parser.set_key("access_token").set_header_name("x-auth").set_header_prefix("JWT");
        parser.add_parser(TokenParser::custom(|request| request.header("x-token").map(str::to_owned)));
    })
```

## Custom claims

Validate claims of your own, as `Claims\Factory::extend` with a claim class, and change the claims every token gets, as `setDefaultClaims`:

```rust
use laravel_jwt_auth::{CustomClaim, JwtConfig};

let jwt = config.section_mut::<JwtConfig>();
jwt.custom_claims.push(CustomClaim::new("tenant", |value| {
    if value.is_string() { Ok(()) } else { Err("Invalid value provided for claim [tenant]".into()) }
}));
jwt.default_claims = ["iss", "iat", "exp", "nbf"].map(str::to_owned).to_vec();
```

A claim that fails its validator rejects the token as invalid, with your message.

## Errors

jwt-auth's exceptions are the variants of `JwtError`: `Jwt` (`JWTException`), `TokenExpired`, `TokenInvalid`, `TokenBlacklisted` (`TokenBlacklistedException` extends `TokenInvalidException`, so `is_token_invalid()` is `true` for both), `InvalidClaim`, and `UserNotDefined`. They have jwt-auth's messages. As in a PHP application, one that reaches the error handler renders as a `500`; the middleware turn them into `401`s. Find one in a `laravel::Error` with `error.downcast_ref::<JwtError>()`.

## Sharing tokens with a PHP application

Tokens are signed and laid out as lcobucci/jwt does for jwt-auth (`{"typ":"JWT","alg":...}` header, string `sub`, `iss`, and `jti`, whole-second dates), so a Rust and a PHP application with the same `JWT_SECRET` (or keys) and `JWT_ALGO` accept each other's tokens. The `prv` claim is a SHA-1 of the model name: in PHP the class name, here `JwtSubject::jwt_subject_model()`, which defaults to the Rust type's name. To accept tokens a PHP application issued, return its class name:

```rust
impl JwtSubject for User {
    fn jwt_subject_model() -> std::borrow::Cow<'static, str> {
        "App\\Models\\User".into()
    }
}
```

## Differences from PHP

- **Guard registration.** Laravel Rust packages can't add drivers to `auth.guards`, so the `jwt` guard is `laravel_jwt_auth::Guard<User>`, a request guard the provider registers with `.guard::<P>()` for a user provider `P`. `authenticate::<User>()` is `auth:api`, and `JwtGuard<User>` is `auth('api')`. Register a guard for each user type.
- **Credentials.** `attempt`, `validate`, and `once` take a login (the field your provider's `find_for_login` looks up, the email by default) and a password, as Laravel Rust's session guard does, instead of a credentials array.
- **`prv`** hashes `JwtSubject::jwt_subject_model()`, the Rust type name by default, instead of the PHP class name. Override it to share tokens with PHP.
- **Subject lock in the middleware.** jwt-auth's `jwt.auth`, `jwt.check`, and `jwt.renew` middleware don't check the `prv` claim, so a token issued for one model authenticates the row with the same ID of another. Here they check it as the guard does, and a token locked to another model gets "User not found". A refresh with `reset_claims` also keeps `prv`, so the new token stays locked to its model.
- **Timing of failed logins.** `attempt`, `validate`, and `once` take as long for a login without an account as for a wrong password, as Laravel Rust's session guard does.
- **`sub`** is read back into the user's ID type, so a PHP token's `"1"` finds the user with ID `1`.
- **The JWT provider** is fixed: jwt-auth's `Lcobucci` provider, implemented with `jsonwebtoken`, and with the `p521` crate for `ES512`, which `jsonwebtoken` has no algorithm for. `providers.jwt`, `providers.auth`, and `providers.storage` can't be swapped. The lcobucci/jwt 5 rule that an HMAC secret be at least as long as the hash (256 bits for `HS256`) is kept; its 2048-bit minimum for RSA keys isn't checked.
- **Decoding errors** keep jwt-auth's messages (`Token Signature could not be verified.`, `Wrong number of segments`, ...), but the detail after `Could not decode token:` comes from `jsonwebtoken` rather than lcobucci/jwt.
- **The blacklist** uses the default cache store without tags (Laravel Rust's cache has none), as jwt-auth does with a store that doesn't support tags; `Blacklist::clear` flushes that store. Laravel Rust's cache has no `forever`, so "forever" entries last ten years, as Laravel's database store keeps them.
- **`decrypt_cookies`** isn't an option: on `web` routes Laravel Rust's `EncryptCookies` middleware already decrypts the `token` cookie, and elsewhere it's read as sent.
- **The parser chain** reads the `Authorization` header only, not the `HTTP_AUTHORIZATION` / `REDIRECT_HTTP_AUTHORIZATION` server variables PHP falls back to, which Laravel Rust doesn't have.
- **`jwt:secret`** can't update the running configuration after writing `.env`, as PHP's sets `jwt.secret` in memory.
- **Encrypted keys** must be encrypted PKCS#8 (`BEGIN ENCRYPTED PRIVATE KEY`), which `openssl genpkey` and OpenSSL 3's `genrsa` write; OpenSSL's older `Proc-Type: 4,ENCRYPTED` keys aren't read. Convert them with `openssl pkcs8 -topk8`.
- **Runtime setters** (`setRequiredClaims`, `setRefreshTTL`, `setDefaultClaims`) are fields of `JwtConfig`, set in `with_config`.
- **Not applicable to Laravel Rust:** publishing the config file (`vendor:publish`), and the Lumen provider and `LumenRouteParams` parser, as Lumen doesn't exist in Rust.
- **Payload factory state.** PHP's payload factory keeps its claims between calls during a request, so claims can leak from one token into the next one made in the same request; here every token starts from its own claims (refreshing still keeps the old token's claims, as in PHP).

## License

JWT Auth for Laravel Rust is open-sourced software licensed under the [MIT license](LICENSE.md). jwt-auth is © Sean Tymon.
