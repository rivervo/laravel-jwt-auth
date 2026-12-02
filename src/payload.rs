//! The token payload and its claims: jwt-auth's `Payload`, `Claims\*`, and `PayloadValidator`.

use std::ops::Index;

use indexmap::IndexMap;
use serde_json::Value;

use crate::config::JwtConfig;
use crate::errors::JwtError;

/// A payload's claims by name, in the order the token holds them.
pub type Claims = IndexMap<String, Value>;

type ClaimValidator = std::sync::Arc<dyn Fn(&Value) -> Result<(), String> + Send + Sync>;

/// A claim of your own: what `Claims\Factory::extend($name, $class)` registers. Its validator
/// runs on every payload that has the claim, and an `Err` rejects the token as invalid with
/// that message, as a claim class's `validatePayload()` throwing `TokenInvalidException`.
///
/// ```ignore
/// use laravel_jwt_auth::{CustomClaim, JwtConfig};
///
/// config.section_mut::<JwtConfig>().custom_claims.push(CustomClaim::new("tenant", |value| {
///     if value.is_string() { Ok(()) } else { Err("Invalid value provided for claim [tenant]".into()) }
/// }));
/// ```
#[derive(Clone)]
pub struct CustomClaim {
    /// The claim's name.
    pub name: String,
    validate: ClaimValidator,
}

impl CustomClaim {
    /// A claim validated by `validate`.
    pub fn new(
        name: impl Into<String>,
        validate: impl Fn(&Value) -> Result<(), String> + Send + Sync + 'static,
    ) -> Self {
        Self {
            name: name.into(),
            validate: std::sync::Arc::new(validate),
        }
    }
}

impl std::fmt::Debug for CustomClaim {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("CustomClaim")
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

/// A token's validated claims: jwt-auth's immutable `Payload`.
///
/// ```ignore
/// let payload = guard.payload().await?;
///
/// let subject = payload.get("sub");
/// let expires = &payload["exp"];
/// let all = payload.to_array();
/// ```
#[derive(Debug, Clone, PartialEq)]
pub struct Payload {
    claims: Claims,
}

impl Payload {
    /// Validates the claims and wraps them, as `new Payload($claims, $validator, $refreshFlow)`.
    pub(crate) fn new(claims: Claims, refresh_flow: bool, config: &JwtConfig) -> laravel::Result<Self> {
        validate(&claims, refresh_flow, config)?;

        Ok(Self { claims })
    }

    /// The `iss` claim: `$payload->getIssuer()`.
    pub fn issuer(&self) -> Option<&Value> {
        self.claims.get("iss")
    }

    /// The `iat` claim: `$payload->getIssuedAt()`.
    pub fn issued_at(&self) -> Option<i64> {
        self.claims.get("iat").and_then(number).map(|seconds| seconds as i64)
    }

    /// The `exp` claim: `$payload->getExpiration()`.
    pub fn expiration(&self) -> Option<i64> {
        self.claims.get("exp").and_then(number).map(|seconds| seconds as i64)
    }

    /// The `nbf` claim: `$payload->getNotBefore()`.
    pub fn not_before(&self) -> Option<i64> {
        self.claims.get("nbf").and_then(number).map(|seconds| seconds as i64)
    }

    /// The `sub` claim: `$payload->getSubject()`.
    pub fn subject(&self) -> Option<&Value> {
        self.claims.get("sub")
    }

    /// The `jti` claim: `$payload->getJwtId()`.
    pub fn jwt_id(&self) -> Option<&Value> {
        self.claims.get("jti")
    }

    /// The `aud` claim: `$payload->getAudience()`.
    pub fn audience(&self) -> Option<&Value> {
        self.claims.get("aud")
    }

    /// The value of a claim, or `None` when the payload doesn't have it: `$payload->get('sub')`.
    /// Like Laravel's `Arr::get`, a dotted name reaches into an object claim.
    pub fn get(&self, claim: &str) -> Option<&Value> {
        if let Some(value) = self.claims.get(claim) {
            return Some(value);
        }

        let mut segments = claim.split('.');
        let mut value = self.claims.get(segments.next()?)?;
        for segment in segments {
            value = match value {
                Value::Object(object) => object.get(segment)?,
                Value::Array(items) => items.get(segment.parse::<usize>().ok()?)?,
                _ => return None,
            };
        }

        Some(value)
    }

    /// Whether the payload has the claim: `$payload->hasKey('exp')`.
    pub fn has_key(&self, claim: &str) -> bool {
        self.get(claim).is_some()
    }

    /// The claims: `$payload->getClaims()`.
    pub fn claims(&self) -> &Claims {
        &self.claims
    }

    /// The claims as a JSON object: `$payload->toArray()` and `$payload->get()`.
    pub fn to_array(&self) -> serde_json::Map<String, Value> {
        self.claims
            .iter()
            .map(|(name, value)| (name.clone(), value.clone()))
            .collect()
    }

    /// The claims as JSON, with unescaped slashes: `$payload->toJson()`.
    pub fn to_json(&self) -> String {
        serde_json::to_string(&self.claims).unwrap_or_default()
    }

    /// The number of claims: `count($payload)`.
    pub fn count(&self) -> usize {
        self.claims.len()
    }

    /// Whether the payload has every one of the claims with an equal value, comparing loosely as
    /// PHP's `==` does, so `"1"` matches `1`: `$payload->matches([...])`. An empty list never
    /// matches.
    pub fn matches<'a>(&self, values: impl IntoIterator<Item = (&'a str, Value)>) -> bool {
        self.matches_with(values, false)
    }

    /// Whether the payload has every one of the claims with an identical value:
    /// `$payload->matchesStrict([...])`.
    pub fn matches_strict<'a>(&self, values: impl IntoIterator<Item = (&'a str, Value)>) -> bool {
        self.matches_with(values, true)
    }

    fn matches_with<'a>(&self, values: impl IntoIterator<Item = (&'a str, Value)>, strict: bool) -> bool {
        let mut any = false;

        for (name, expected) in values {
            any = true;
            let Some(value) = self.claims.get(name) else {
                return false;
            };
            let equal = if strict {
                *value == expected
            } else {
                loosely_equal(value, &expected)
            };
            if !equal {
                return false;
            }
        }

        any
    }
}

impl Index<&str> for Payload {
    type Output = Value;

    /// `$payload['sub']`: the claim's value, or `null` when the payload doesn't have it.
    fn index(&self, claim: &str) -> &Value {
        self.get(claim).unwrap_or(&Value::Null)
    }
}

/// PHP's `==` for the scalar values claims usually hold.
fn loosely_equal(left: &Value, right: &Value) -> bool {
    if left == right {
        return true;
    }

    match (number(left), number(right)) {
        (Some(left), Some(right)) => left == right,
        _ => false,
    }
}

/// Runs `PayloadValidator::check`: the required claims, then each claim's payload or refresh
/// checks.
fn validate(claims: &Claims, refresh_flow: bool, config: &JwtConfig) -> laravel::Result<()> {
    let required = &config.required_claims;
    if !required.is_empty() && !required.iter().all(|claim| claims.contains_key(claim)) {
        return Err(JwtError::invalid("JWT payload does not contain the required claims").into());
    }

    // Custom claim classes validate their value, as `Claim::validatePayload()`.
    if !refresh_flow {
        for claim in &config.custom_claims {
            if let Some(value) = claims.get(&claim.name)
                && let Err(message) = (claim.validate)(value)
            {
                return Err(JwtError::invalid(message).into());
            }
        }
    }

    let leeway = i64::try_from(config.leeway).unwrap_or(i64::MAX);

    if refresh_flow {
        let Some(refresh_ttl) = config.refresh_ttl else {
            return Ok(());
        };

        if let Some(iat) = claims.get("iat").and_then(number) {
            let refreshable_until = iat + refresh_ttl as f64 * 60.0;
            if is_past(refreshable_until, leeway) {
                return Err(JwtError::expired("Token has expired and can no longer be refreshed").into());
            }
        }

        return Ok(());
    }

    for (name, value) in claims {
        let Some(value) = number(value) else {
            continue;
        };

        match name.as_str() {
            "exp" if is_past(value, leeway) => return Err(JwtError::expired("Token has expired").into()),
            "iat" if is_future(value, leeway) => {
                return Err(JwtError::invalid("Issued At (iat) timestamp cannot be in the future").into());
            }
            "nbf" if is_future(value, leeway) => {
                return Err(JwtError::invalid("Not Before (nbf) timestamp cannot be in the future").into());
            }
            _ => {}
        }
    }

    Ok(())
}

/// The checks that creating a claim runs, `Claim::validateCreate`: the date claims must be
/// numeric, and `iat` can't be in the future (without leeway, as PHP sets it afterwards).
pub(crate) fn validate_create(name: &str, value: &Value) -> laravel::Result<()> {
    if !matches!(name, "exp" | "iat" | "nbf") {
        return Ok(());
    }

    let Some(timestamp) = number(value) else {
        return Err(JwtError::InvalidClaim(name.to_owned()).into());
    };

    if name == "iat" && is_future(timestamp, 0) {
        return Err(JwtError::InvalidClaim(name.to_owned()).into());
    }

    Ok(())
}

/// A JSON number or numeric string as a number, as PHP's `is_numeric` accepts it.
pub(crate) fn number(value: &Value) -> Option<f64> {
    match value {
        Value::Number(number) => number.as_f64(),
        Value::String(text) => text
            .trim_start()
            .parse::<f64>()
            .ok()
            .filter(|number| number.is_finite()),
        _ => None,
    }
}

/// The current time, in microseconds since the epoch, as Carbon compares it.
pub(crate) fn now_micros() -> i128 {
    i128::from(laravel::now().timestamp().as_microsecond())
}

/// The current Unix timestamp, in whole seconds.
pub(crate) fn now_seconds() -> i64 {
    laravel::now().timestamp().as_second()
}

fn micros(timestamp: f64) -> i128 {
    (timestamp * 1_000_000.0) as i128
}

/// `Utils::isPast($timestamp, $leeway)`.
pub(crate) fn is_past(timestamp: f64, leeway: i64) -> bool {
    micros(timestamp + leeway as f64) < now_micros()
}

/// `Utils::isFuture($timestamp, $leeway)`.
pub(crate) fn is_future(timestamp: f64, leeway: i64) -> bool {
    micros(timestamp - leeway as f64) > now_micros()
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::{Claims, Payload, loosely_equal, number};

    fn payload(claims: Value) -> Payload {
        let Value::Object(object) = claims else { unreachable!() };
        Payload {
            claims: object.into_iter().collect::<Claims>(),
        }
    }

    #[test]
    fn claims_are_read_like_php_arrays() {
        let payload = payload(json!({ "sub": 1, "foo": { "bar": [1, 2] } }));

        assert_eq!(payload.get("sub"), Some(&json!(1)));
        assert_eq!(payload.get("foo.bar.1"), Some(&json!(2)));
        assert_eq!(payload["missing"], Value::Null);
        assert!(payload.has_key("foo"));
        assert_eq!(payload.count(), 2);
    }

    #[test]
    fn matching_compares_loosely_unless_strict() {
        let payload = payload(json!({ "sub": "1", "foo": "bar" }));

        assert!(payload.matches([("sub", json!(1)), ("foo", json!("bar"))]));
        assert!(!payload.matches_strict([("sub", json!(1))]));
        assert!(payload.matches_strict([("sub", json!("1"))]));
        assert!(!payload.matches([("baz", json!(1))]));
        assert!(!payload.matches(std::iter::empty()));
        assert!(loosely_equal(&json!(1.0), &json!(1)));
    }

    #[test]
    fn numeric_strings_are_numbers() {
        assert_eq!(number(&json!("123")), Some(123.0));
        assert_eq!(number(&json!(12.5)), Some(12.5));
        assert_eq!(number(&json!("abc")), None);
        assert_eq!(number(&json!(true)), None);
    }
}
