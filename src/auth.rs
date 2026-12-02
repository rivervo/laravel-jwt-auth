//! The `JWTAuth` and `JWTFactory` facades: working with tokens directly, without a guard.

use laravel::http::Request;
use serde_json::Value;

use crate::codec;
use crate::config::{self, JwtConfig};
use crate::jwt::{Jwt, TokenSource};
use crate::payload::{Claims, Payload};
use crate::subject::JwtSubject;

/// Tokens without a guard: the `JWTAuth` facade.
///
/// ```ignore
/// use laravel_jwt_auth::JwtAuth;
///
/// // JWTAuth::parseToken()->getPayload()
/// let payload = JwtAuth::parse_token(&request)?.get_payload().await?;
///
/// // JWTAuth::claims(['role' => 'admin'])->fromUser($user)
/// let token = JwtAuth::new(&request).claims([("role", "admin")]).from_user(&user)?;
/// ```
#[derive(Debug, Clone)]
pub struct JwtAuth {
    jwt: Jwt,
}

impl JwtAuth {
    /// A `JWTAuth` for the request, which reads its token from it when asked and uses its URL as
    /// the `iss` claim.
    #[must_use]
    pub fn new(request: &Request) -> Self {
        Self {
            jwt: Jwt::new(request.url(), TokenSource::of(request)),
        }
    }

    /// A `JWTAuth` outside a request, such as in a command or job, with `issuer` as the `iss`
    /// claim.
    #[must_use]
    pub fn with_issuer(issuer: impl Into<String>) -> Self {
        Self {
            jwt: Jwt::new(issuer.into(), TokenSource::default()),
        }
    }

    /// Reads the token from the request with the parser chain: `JWTAuth::parseToken()`.
    ///
    /// # Errors
    ///
    /// Fails with `The token could not be parsed from the request` when it has none.
    pub fn parse_token(request: &Request) -> laravel::Result<Self> {
        let mut auth = Self::new(request);
        auth.jwt.parse_token()?;
        Ok(auth)
    }

    /// Uses this token: `JWTAuth::setToken($token)`.
    ///
    /// # Errors
    ///
    /// Fails when the token isn't made of three segments.
    pub fn set_token(mut self, token: &str) -> laravel::Result<Self> {
        self.jwt.set_token(token)?;
        Ok(self)
    }

    /// The token, read from the request when none was set: `JWTAuth::getToken()`.
    pub fn get_token(&mut self) -> Option<String> {
        self.jwt.get_token()
    }

    /// Adds claims to the tokens this makes: `JWTAuth::claims([...])`.
    #[must_use]
    pub fn claims<K: Into<String>, V: Into<Value>>(mut self, claims: impl IntoIterator<Item = (K, V)>) -> Self {
        for (name, value) in claims {
            self.jwt.custom_claims.insert(name.into(), value.into());
        }
        self
    }

    /// A token for the user: `JWTAuth::fromUser($user)`.
    ///
    /// # Errors
    ///
    /// Fails when the token can't be signed.
    #[allow(clippy::wrong_self_convention)]
    pub fn from_user<U: JwtSubject>(&self, user: &U) -> laravel::Result<String> {
        self.jwt.from_subject(user)
    }

    /// The token's validated payload, checked against the blacklist: `JWTAuth::getPayload()`.
    ///
    /// # Errors
    ///
    /// Fails when there's no token, or it's invalid, expired, or blacklisted.
    pub async fn get_payload(&self) -> laravel::Result<Payload> {
        self.jwt.get_payload().await
    }

    /// Whether the token is valid: `JWTAuth::check()`.
    pub async fn check(&self) -> bool {
        self.get_payload().await.is_ok()
    }

    /// Whether the token's `prv` claim is for `U`, so `sub` is one of its keys:
    /// `JWTAuth::checkSubjectModel()`.
    ///
    /// # Errors
    ///
    /// Fails when the payload can't be read.
    pub async fn check_subject_model<U: JwtSubject>(&self) -> laravel::Result<bool> {
        self.jwt.check_subject_model(&U::jwt_subject_model()).await
    }

    /// Blacklists the token: `JWTAuth::invalidate($forceForever)`.
    ///
    /// # Errors
    ///
    /// Fails when there's no token, it's invalid, or the blacklist is disabled.
    pub async fn invalidate(&self, force_forever: bool) -> laravel::Result<()> {
        self.jwt.invalidate(force_forever).await
    }

    /// A new token for the same subject, blacklisting this one: `JWTAuth::refresh()`.
    ///
    /// # Errors
    ///
    /// Fails when there's no token, or it can no longer be refreshed.
    pub async fn refresh(&self, force_forever: bool, reset_claims: bool) -> laravel::Result<String> {
        self.jwt.refresh(force_forever, reset_claims).await
    }

    /// Signs a payload into a token: `JWTAuth::encode($payload)`.
    ///
    /// # Errors
    ///
    /// Fails when the token can't be signed.
    pub fn encode(payload: &Payload) -> laravel::Result<String> {
        codec::encode(payload.claims(), &config::current())
    }
}

/// Payloads without a user: the `JWTFactory` facade.
///
/// ```ignore
/// use laravel_jwt_auth::{JwtAuth, JwtFactory};
///
/// // JWTFactory::customClaims(['sub' => 'service'])->make()
/// let payload = JwtFactory::new("https://example.com").custom_claims([("sub", "service")]).make()?;
/// let token = JwtAuth::encode(&payload)?;
/// ```
#[derive(Debug, Clone)]
pub struct JwtFactory {
    jwt: Jwt,
}

impl JwtFactory {
    /// A factory with `issuer` as the `iss` claim.
    #[must_use]
    pub fn new(issuer: impl Into<String>) -> Self {
        Self {
            jwt: Jwt::new(issuer.into(), TokenSource::default()),
        }
    }

    /// Adds claims: `JWTFactory::customClaims([...])` and `claims([...])`.
    #[must_use]
    pub fn custom_claims<K: Into<String>, V: Into<Value>>(mut self, claims: impl IntoIterator<Item = (K, V)>) -> Self {
        for (name, value) in claims {
            self.jwt.custom_claims.insert(name.into(), value.into());
        }
        self
    }

    /// Sets the TTL in minutes, `None` for no expiry: `JWTFactory::setTTL($ttl)`.
    #[must_use]
    pub fn set_ttl(mut self, minutes: Option<u64>) -> Self {
        self.jwt.ttl = Some(minutes);
        self
    }

    /// The TTL in minutes: `JWTFactory::getTTL()`.
    #[must_use]
    pub fn get_ttl(&self) -> Option<u64> {
        self.jwt.ttl(&config::current())
    }

    /// The payload, with the default claims and the custom ones: `JWTFactory::make()`.
    ///
    /// # Errors
    ///
    /// Fails when a claim is invalid, or a required claim is missing.
    pub fn make(&self) -> laravel::Result<Payload> {
        self.jwt.make_custom(&config::current())
    }
}

/// Verifies a token's signature with `config` and returns its claims, without checking its
/// times or the blacklist: `JWT::manager()->getJWTProvider()->decode($token)`.
///
/// # Errors
///
/// Fails when the signature doesn't verify or the token can't be decoded.
pub fn decode_token(token: &str, config: &JwtConfig) -> laravel::Result<Claims> {
    codec::decode(token, config)
}
