//! jwt-auth's configuration section: `config/jwt.php`.

use laravel::config::{Env, Section};

/// jwt-auth's settings, read from the same environment variables as `config/jwt.php`.
///
/// Every field may be changed in your application's `with_config` callback, as you would edit the
/// published `config/jwt.php`:
///
/// ```ignore
/// use laravel_jwt_auth::JwtConfig;
///
/// Application::configure()
///     .with_config(|config, _| {
///         config.section_mut::<JwtConfig>().persistent_claims = vec!["foo".to_owned()];
///     })
/// ```
#[derive(Debug, Clone, Section)]
pub struct JwtConfig {
    /// The secret that signs tokens with a symmetric algorithm (`HS256`, `HS384`, `HS512`).
    /// Run `jwt:secret` to generate one. `JWT_SECRET`.
    #[env("JWT_SECRET")]
    pub secret: Option<String>,

    /// The public key, for an asymmetric algorithm (`RS*`, `ES*`): the PEM contents, or a path
    /// prefixed with `file://`. `jwt.keys.public`, `JWT_PUBLIC_KEY`.
    #[env("JWT_PUBLIC_KEY")]
    pub public_key: Option<String>,

    /// The private key, for an asymmetric algorithm: the PEM contents, or a path prefixed with
    /// `file://`. `jwt.keys.private`, `JWT_PRIVATE_KEY`.
    #[env("JWT_PRIVATE_KEY")]
    pub private_key: Option<String>,

    /// The passphrase of the private key. `jwt.keys.passphrase`, `JWT_PASSPHRASE`. Encrypted
    /// private keys aren't supported yet, so setting it makes signing fail with an error that
    /// says so.
    #[env("JWT_PASSPHRASE")]
    pub passphrase: Option<String>,

    /// The time in minutes that a token is valid for. `None` gives tokens no `exp` claim, which
    /// also needs `exp` removed from [`required_claims`](Self::required_claims). `JWT_TTL`, which
    /// may be `null`.
    #[env(with = ttl_from_env)]
    pub ttl: Option<u64>,

    /// The time in minutes, counted from a token's `iat`, within which the token can be refreshed.
    /// `None` makes tokens refreshable forever. `JWT_REFRESH_TTL`, which may be `null`.
    #[env(with = refresh_ttl_from_env)]
    pub refresh_ttl: Option<u64>,

    /// The signing algorithm: `HS256`, `HS384`, `HS512`, `RS256`, `RS384`, `RS512`, `ES256`, or
    /// `ES384`. `JWT_ALGO`.
    #[env("JWT_ALGO", default = "HS256")]
    pub algo: String,

    /// The claims that every token must have.
    #[section(default = ["iss", "iat", "exp", "nbf", "sub", "jti"].map(str::to_owned).to_vec())]
    pub required_claims: Vec<String>,

    /// The claims that a refreshed token keeps from the token it replaces when the refresh resets
    /// its claims.
    #[section(default = Vec::new())]
    pub persistent_claims: Vec<String>,

    /// Whether tokens carry a `prv` claim, a hash of the subject's model, so that a token issued
    /// for one model can't authenticate another that has the same ID.
    #[section(default = true)]
    pub lock_subject: bool,

    /// The seconds of leeway when checking the `exp`, `iat`, and `nbf` claims, for clock skew.
    /// `JWT_LEEWAY`.
    #[env("JWT_LEEWAY", default = 0)]
    pub leeway: u64,

    /// Whether invalidated tokens are kept in the blacklist. Logging out and invalidating need it.
    /// `JWT_BLACKLIST_ENABLED`.
    #[env("JWT_BLACKLIST_ENABLED", default = true)]
    pub blacklist_enabled: bool,

    /// Where tokens are read from: the parser chain and its settings.
    #[section(default = crate::parser::ParserConfig::default())]
    pub parser: crate::parser::ParserConfig,

    /// The claims every new payload gets: the payload factory's `setDefaultClaims`. `iss`,
    /// `iat`, `exp`, `nbf` and `jti`.
    #[section(default = ["iss", "iat", "exp", "nbf", "jti"].map(str::to_owned).to_vec())]
    pub default_claims: Vec<String>,

    /// Claims of your own and how they are validated: `Claims\Factory::extend`.
    #[section(default = Vec::new())]
    pub custom_claims: Vec<crate::payload::CustomClaim>,

    /// The seconds that a blacklisted token keeps working, for concurrent requests that send the
    /// same token while it's refreshed. `JWT_BLACKLIST_GRACE_PERIOD`.
    #[env("JWT_BLACKLIST_GRACE_PERIOD", default = 0)]
    pub blacklist_grace_period: u64,
}

/// `JWT_TTL`, which defaults to 60 minutes and may be `null`.
fn ttl_from_env(env: &Env) -> Option<u64> {
    nullable_minutes(env, "JWT_TTL", 60)
}

/// `JWT_REFRESH_TTL`, which defaults to two weeks and may be `null`.
fn refresh_ttl_from_env(env: &Env) -> Option<u64> {
    nullable_minutes(env, "JWT_REFRESH_TTL", 20_160)
}

/// A number of minutes, or `None` for `null` as PHP's `env()` reads it.
fn nullable_minutes(env: &Env, name: &str, default: u64) -> Option<u64> {
    match env.get::<String>(name) {
        None => Some(default),
        Some(value) if matches!(value.trim().to_ascii_lowercase().as_str(), "null" | "(null)" | "") => None,
        // Any other value must be a number; `get` reports one that isn't, so the app won't start...
        Some(_) => Some(env.get::<u64>(name).unwrap_or(default)),
    }
}

/// Returns the jwt-auth section of the application handling the current request, job, or command.
pub(crate) fn current() -> JwtConfig {
    laravel::config().section::<JwtConfig>().clone()
}
