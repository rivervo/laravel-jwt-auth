//! The blacklist of invalidated tokens: jwt-auth's `Blacklist`, stored in the framework cache like
//! its `Providers\Storage\Illuminate`.

use laravel::cache;
use laravel::time::ToSpan;
use serde_json::{Value, json};

use crate::config::{self, JwtConfig};
use crate::payload::{Payload, is_future, now_seconds, number};

/// What `addForever` stores.
const FOREVER: &str = "forever";

/// How long a "forever" entry lasts: ten years, as Laravel's database cache store keeps a
/// `forever` item, since Laravel Rust's cache has no `forever`.
const FOREVER_SECONDS: i64 = 315_360_000;

/// The blacklist of invalidated tokens, kept in the application's default cache store under each
/// token's `jti`.
///
/// ```ignore
/// let blacklist = laravel_jwt_auth::Blacklist::new();
/// if blacklist.has(&payload).await? { /* ... */ }
/// ```
#[derive(Debug, Clone)]
pub struct Blacklist {
    grace_period: u64,
    refresh_ttl: u64,
}

impl Default for Blacklist {
    fn default() -> Self {
        Self::new()
    }
}

impl Blacklist {
    /// The blacklist, with the configured grace period and refresh TTL.
    pub fn new() -> Self {
        Self::from_config(&config::current())
    }

    pub(crate) fn from_config(config: &JwtConfig) -> Self {
        Self {
            grace_period: config.blacklist_grace_period,
            refresh_ttl: config.refresh_ttl.unwrap_or(0),
        }
    }

    /// Adds the token to the blacklist until it can no longer be refreshed, or forever when it
    /// doesn't expire: `$blacklist->add($payload)`.
    pub async fn add(&self, payload: &Payload) -> laravel::Result<bool> {
        if !payload.has_key("exp") {
            return self.add_forever(payload).await;
        }

        let key = key(payload);
        if cache::get::<Value>(&key).await?.is_some_and(|value| !is_empty(&value)) {
            return Ok(true);
        }

        let valid_until = now_seconds().saturating_add(i64::try_from(self.grace_period).unwrap_or(i64::MAX));
        let seconds = self.minutes_until_expired(payload).saturating_mul(60);
        cache::put(&key, json!({ "valid_until": valid_until }), seconds.seconds()).await?;

        Ok(true)
    }

    /// The minutes until the later of the token's expiry and the end of its refresh window, plus
    /// one: `getMinutesUntilExpired`.
    fn minutes_until_expired(&self, payload: &Payload) -> i64 {
        let exp = number(&payload["exp"]).unwrap_or_default();
        let iat = number(&payload["iat"]).unwrap_or_default();
        let refresh_until = iat + self.refresh_ttl as f64 * 60.0;
        let expiration = exp.max(refresh_until) + 60.0;
        let now = crate::payload::now_micros() as f64 / 1_000_000.0;

        ((expiration - now).abs() / 60.0).ceil() as i64
    }

    /// Adds the token to the blacklist for good: `$blacklist->addForever($payload)`.
    pub async fn add_forever(&self, payload: &Payload) -> laravel::Result<bool> {
        cache::put(&key(payload), FOREVER, FOREVER_SECONDS.seconds()).await?;

        Ok(true)
    }

    /// Whether the token is blacklisted, after its grace period: `$blacklist->has($payload)`.
    pub async fn has(&self, payload: &Payload) -> laravel::Result<bool> {
        let Some(value) = cache::get::<Value>(&key(payload)).await? else {
            return Ok(false);
        };

        if value.as_str() == Some(FOREVER) {
            return Ok(true);
        }

        let valid_until = value.get("valid_until").and_then(number);

        Ok(!is_empty(&value) && !valid_until.is_some_and(|valid_until| is_future(valid_until, 0)))
    }

    /// Takes the token off the blacklist: `$blacklist->remove($payload)`.
    pub async fn remove(&self, payload: &Payload) -> laravel::Result<bool> {
        cache::forget(&key(payload)).await
    }

    /// Empties the blacklist: `$blacklist->clear()`. As with a cache store without tags in PHP,
    /// this flushes the whole default cache store.
    pub async fn clear(&self) -> laravel::Result<bool> {
        cache::flush().await?;

        Ok(true)
    }

    /// The grace period, in seconds.
    pub fn grace_period(&self) -> u64 {
        self.grace_period
    }

    /// Sets the grace period, in seconds.
    pub fn set_grace_period(&mut self, seconds: u64) -> &mut Self {
        self.grace_period = seconds;
        self
    }

    /// The refresh TTL, in minutes.
    pub fn refresh_ttl(&self) -> u64 {
        self.refresh_ttl
    }

    /// Sets the refresh TTL, in minutes.
    pub fn set_refresh_ttl(&mut self, minutes: u64) -> &mut Self {
        self.refresh_ttl = minutes;
        self
    }
}

/// The cache key of the token: its `jti`.
fn key(payload: &Payload) -> String {
    match &payload["jti"] {
        Value::String(jti) => jti.clone(),
        Value::Null => String::new(),
        other => other.to_string(),
    }
}

/// PHP's `empty()` for a stored value.
fn is_empty(value: &Value) -> bool {
    match value {
        Value::Null => true,
        Value::Bool(value) => !value,
        Value::String(value) => value.is_empty() || value == "0",
        Value::Array(items) => items.is_empty(),
        Value::Object(object) => object.is_empty(),
        Value::Number(number) => number.as_f64() == Some(0.0),
    }
}
