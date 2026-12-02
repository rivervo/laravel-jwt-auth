//! The token workflow: jwt-auth's `JWT`, `Manager`, payload `Factory`, and token `Parser`.

use serde_json::Value;
use sha1::{Digest, Sha1};

use crate::blacklist::Blacklist;
use crate::codec;
use crate::config::{self, JwtConfig};
use crate::errors::JwtError;
use crate::parser::TokenParser;
use crate::payload::{Claims, Payload, now_seconds, validate_create};
use crate::subject::JwtSubject;

/// The places a token is read from, in the order jwt-auth's parser chain tries them:
/// `AuthHeaders`, `QueryString`, `InputSource`, `RouteParams`, then `Cookies`.
#[derive(Debug, Clone, Default)]
pub(crate) struct TokenSource {
    candidates: Vec<Option<String>>,
}

impl TokenSource {
    /// The candidates from the request. The body's input is only there when it was read, as in
    /// a handler or after [`load_input`](laravel::http::Request::load_input) in a middleware.
    pub(crate) fn of(request: &laravel::http::Request) -> Self {
        let parser = config::current().parser;
        let key = parser.key.as_str();

        let candidates = parser
            .chain
            .iter()
            .map(|source| match source {
                TokenParser::AuthHeaders => request
                    .header(&parser.header_name)
                    .and_then(|value| auth_header(value, &parser.header_prefix)),
                TokenParser::QueryString => request.uri().query().and_then(|query| query_param(query, key)),
                TokenParser::InputSource => input(request, key),
                TokenParser::RouteParams => request
                    .current_route()
                    .and_then(|route| route.param(key))
                    .map(str::to_owned),
                TokenParser::Cookies => cookie(request, key),
                TokenParser::Custom(parse) => parse(request),
            })
            .collect();

        Self { candidates }
    }

    pub(crate) fn parse(&self) -> Option<String> {
        self.candidates
            .iter()
            .flatten()
            .find(|token| !token.is_empty() && *token != "0")
            .cloned()
    }
}

/// The `AuthHeaders` parser: the text after the last `bearer` (in any case), up to a comma.
pub(crate) fn auth_header(header: &str, prefix: &str) -> Option<String> {
    let lower = header.to_ascii_lowercase();
    let prefix = prefix.to_ascii_lowercase();
    let position = lower.rfind(&prefix)?;
    let rest = &header[position + prefix.len()..];
    let rest = rest.split_once(',').map_or(rest, |(token, _)| token);

    Some(codec::php_trim(rest).to_owned())
}

/// The last value of a query string parameter, as PHP's `parse_str` keeps it.
fn query_param(query: &str, name: &str) -> Option<String> {
    query
        .split('&')
        .filter_map(|pair| {
            let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
            (percent_decode(key) == name).then(|| percent_decode(value))
        })
        .next_back()
}

fn percent_decode(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut index = 0;

    while index < bytes.len() {
        match bytes[index] {
            b'+' => decoded.push(b' '),
            b'%' if index + 2 < bytes.len() => match (hex(bytes[index + 1]), hex(bytes[index + 2])) {
                (Some(high), Some(low)) => {
                    decoded.push(high * 16 + low);
                    index += 2;
                }
                _ => decoded.push(b'%'),
            },
            byte => decoded.push(byte),
        }
        index += 1;
    }

    String::from_utf8_lossy(&decoded).into_owned()
}

fn hex(byte: u8) -> Option<u8> {
    (byte as char).to_digit(16).and_then(|digit| u8::try_from(digit).ok())
}

/// A cookie's value, as the request sent it. On `web` routes, Laravel has already decrypted it.
/// The request input's `key` field: `InputSource`, which reads `$request->input($key)`. That is
/// the body's field when the body was read and has it, or else the query string parameter.
fn input(request: &laravel::http::Request, key: &str) -> Option<String> {
    let body = request.parse::<serde_json::Map<String, Value>>().unwrap_or_default();
    let Some(value) = body.get(key) else {
        return request.uri().query().and_then(|query| query_param(query, key));
    };
    match value {
        Value::String(token) => Some(token.clone()),
        Value::Null => None,
        other => Some(other.to_string()),
    }
}

fn cookie(request: &laravel::http::Request, name: &str) -> Option<String> {
    request.cookie(name)
}

/// The SHA-1 of a model name: `hashSubjectModel`.
pub(crate) fn hash_subject_model(model: &str) -> String {
    hex::encode(Sha1::digest(model.as_bytes()))
}

/// The state of jwt-auth's `JWT` object for one request: the current token, the inline custom
/// claims, and the payload factory's TTL.
#[derive(Debug, Clone)]
pub(crate) struct Jwt {
    pub(crate) token: Option<String>,
    pub(crate) custom_claims: Claims,
    /// The factory's TTL in minutes, once `setTTL` changed it.
    pub(crate) ttl: Option<Option<u64>>,
    /// The `iss` claim: the URL of the request, without its query string.
    pub(crate) issuer: String,
    pub(crate) source: TokenSource,
}

impl Jwt {
    pub(crate) fn new(issuer: String, source: TokenSource) -> Self {
        Self {
            token: None,
            custom_claims: Claims::new(),
            ttl: None,
            issuer,
            source,
        }
    }

    /// The factory's TTL in minutes: `$factory->getTTL()`.
    pub(crate) fn ttl(&self, config: &JwtConfig) -> Option<u64> {
        self.ttl.unwrap_or(config.ttl)
    }

    /// `$jwt->setToken($token)`: checks the token's structure and keeps it.
    pub(crate) fn set_token(&mut self, token: &str) -> Result<(), JwtError> {
        codec::check_structure(token)?;
        self.token = Some(token.to_owned());

        Ok(())
    }

    /// `$jwt->parseToken()`: reads the token from the request.
    pub(crate) fn parse_token(&mut self) -> Result<(), JwtError> {
        let Some(token) = self.source.parse() else {
            return Err(JwtError::jwt("The token could not be parsed from the request"));
        };

        self.set_token(&token)
    }

    /// `$jwt->getToken()`: the current token, parsed from the request when there's none yet. A
    /// token that can't be parsed gives `None`.
    pub(crate) fn get_token(&mut self) -> Option<String> {
        if self.token.is_none() && self.parse_token().is_err() {
            self.token = None;
        }

        self.token.clone()
    }

    fn require_token(&self) -> laravel::Result<String> {
        self.token
            .clone()
            .ok_or_else(|| JwtError::jwt("A token is required").into())
    }

    /// Builds a payload: `Factory::make`. `base` is the factory's claims collection (empty, or
    /// a decoded token's claims when refreshing without resetting them); the default claims are
    /// put over it, then the custom claims.
    fn make(&self, base: Claims, custom: Claims, refresh_flow: bool, config: &JwtConfig) -> laravel::Result<Payload> {
        let mut claims = base;
        let now = now_seconds();
        let ttl = self.ttl(config);

        for name in &config.default_claims {
            let value = match name.as_str() {
                "iss" => Value::from(self.issuer.clone()),
                "iat" | "nbf" => Value::from(now),
                "exp" => match ttl {
                    Some(minutes) => Value::from(now.saturating_add(i64::try_from(minutes).unwrap_or(i64::MAX) * 60)),
                    None => continue,
                },
                _ => Value::from(laravel::str::random(16)),
            };
            claims.insert(name.clone(), value);
        }

        for (name, value) in custom {
            claims.insert(name, value);
        }

        for (name, value) in &claims {
            validate_create(name, value)?;
        }

        Payload::new(claims, refresh_flow, config)
    }

    /// The payload for a subject: `$jwt->makePayload($subject)`.
    /// A payload of the custom claims alone: `JWTFactory::make()`.
    pub(crate) fn make_custom(&self, config: &JwtConfig) -> laravel::Result<Payload> {
        self.make(Claims::new(), self.custom_claims.clone(), false, config)
    }

    pub(crate) fn make_payload<U: JwtSubject>(&self, subject: &U, config: &JwtConfig) -> laravel::Result<Payload> {
        let mut claims = Claims::new();
        claims.insert("sub".to_owned(), subject.get_jwt_identifier());
        if config.lock_subject {
            claims.insert(
                "prv".to_owned(),
                Value::from(hash_subject_model(&U::jwt_subject_model())),
            );
        }
        claims.extend(subject.get_jwt_custom_claims());
        claims.extend(self.custom_claims.clone());

        self.make(Claims::new(), claims, false, config)
    }

    /// A token for the subject: `$jwt->fromSubject($subject)`.
    #[allow(clippy::wrong_self_convention)]
    pub(crate) fn from_subject<U: JwtSubject>(&self, subject: &U) -> laravel::Result<String> {
        let config = config::current();
        let payload = self.make_payload(subject, &config)?;

        codec::encode(payload.claims(), &config)
    }

    /// Decodes the token and validates its payload: `$manager->decode($token, $checkBlacklist)`.
    async fn decode(
        &self,
        token: &str,
        check_blacklist: bool,
        refresh_flow: bool,
        config: &JwtConfig,
    ) -> laravel::Result<Payload> {
        let claims = codec::decode(token, config)?;
        let payload = self.make(Claims::new(), claims, refresh_flow, config)?;

        if check_blacklist && config.blacklist_enabled && Blacklist::from_config(config).has(&payload).await? {
            return Err(JwtError::TokenBlacklisted("The token has been blacklisted".to_owned()).into());
        }

        Ok(payload)
    }

    /// The current token's payload: `$jwt->getPayload()`.
    pub(crate) async fn get_payload(&self) -> laravel::Result<Payload> {
        let token = self.require_token()?;

        self.decode(&token, true, false, &config::current()).await
    }

    /// Blacklists the current token: `$jwt->invalidate($forceForever)`.
    pub(crate) async fn invalidate(&self, force_forever: bool) -> laravel::Result<()> {
        let token = self.require_token()?;

        self.invalidate_token(&token, force_forever, false, &config::current())
            .await
    }

    async fn invalidate_token(
        &self,
        token: &str,
        force_forever: bool,
        refresh_flow: bool,
        config: &JwtConfig,
    ) -> laravel::Result<()> {
        if !config.blacklist_enabled {
            return Err(JwtError::jwt("You must have the blacklist enabled to invalidate a token.").into());
        }

        let payload = self.decode(token, false, refresh_flow, config).await?;
        let blacklist = Blacklist::from_config(config);
        if force_forever {
            blacklist.add_forever(&payload).await?;
        } else {
            blacklist.add(&payload).await?;
        }

        Ok(())
    }

    /// Refreshes the current token, blacklisting it: `$jwt->refresh($forceForever, $resetClaims)`.
    ///
    /// The new token keeps the old one's `iat`, so it can only be refreshed within the refresh
    /// TTL of the first token. Without `reset_claims` it keeps every other claim of the old token
    /// too; with it, only `sub`, `prv`, and the persistent claims.
    pub(crate) async fn refresh(&self, force_forever: bool, reset_claims: bool) -> laravel::Result<String> {
        let token = self.require_token()?;
        let config = config::current();

        let payload = self.decode(&token, true, true, &config).await?;

        let mut claims = self.custom_claims.clone();
        for name in &config.persistent_claims {
            if let Some(value) = payload.claims().get(name) {
                claims.insert(name.clone(), value.clone());
            }
        }
        claims.insert("sub".to_owned(), payload["sub"].clone());
        claims.insert("iat".to_owned(), payload["iat"].clone());
        // The new token stays locked to the old one's model, even when its claims are reset...
        if let Some(prv) = payload.claims().get("prv") {
            claims.insert("prv".to_owned(), prv.clone());
        }

        if config.blacklist_enabled {
            self.invalidate_token(&token, force_forever, true, &config).await?;
        }

        let base = if reset_claims {
            Claims::new()
        } else {
            payload.claims().clone()
        };
        let payload = self.make(base, claims, true, &config)?;

        codec::encode(payload.claims(), &config)
    }

    /// Whether the token's `prv` claim, if any, matches the model: `$jwt->checkSubjectModel()`.
    pub(crate) async fn check_subject_model(&self, model: &str) -> laravel::Result<bool> {
        let payload = self.get_payload().await?;

        Ok(match payload.get("prv") {
            None | Some(Value::Null) => true,
            Some(Value::String(prv)) => *prv == hash_subject_model(model),
            Some(_) => false,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::{auth_header, hash_subject_model, percent_decode, query_param};

    #[test]
    fn the_auth_header_parser_reads_bearer_tokens() {
        assert_eq!(auth_header("Bearer foobar", "bearer").as_deref(), Some("foobar"));
        assert_eq!(auth_header("bearer foobar", "bearer").as_deref(), Some("foobar"));
        assert_eq!(
            auth_header("Bearer foobar, Basic abc", "bearer").as_deref(),
            Some("foobar")
        );
        assert_eq!(
            auth_header("Basic abc, Bearer foobar", "bearer").as_deref(),
            Some("foobar")
        );
        assert_eq!(auth_header("Bearer  foobar ", "bearer").as_deref(), Some("foobar"));
        assert_eq!(auth_header("Basic abc", "bearer"), None);
        assert_eq!(auth_header("Bearer ", "bearer").as_deref(), Some(""));
    }

    #[test]
    fn the_query_string_parser_reads_the_last_token() {
        assert_eq!(query_param("token=foo&a=b", "token").as_deref(), Some("foo"));
        assert_eq!(query_param("token=foo&token=bar", "token").as_deref(), Some("bar"));
        assert_eq!(query_param("a=b", "token"), None);
        assert_eq!(percent_decode("a%2Eb+c%"), "a.b c%");
    }

    #[test]
    fn the_subject_model_is_hashed_with_sha1() {
        assert_eq!(
            hash_subject_model("App\\Models\\User"),
            "23bd5c8949f600adb39e701c400872db7a5976f7"
        );
    }
}
