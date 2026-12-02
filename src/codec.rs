//! Signing and verifying tokens: jwt-auth's `Providers\JWT\Lcobucci`, on the `jsonwebtoken` crate.

use jsonwebtoken::errors::ErrorKind;
use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header, Validation};
use serde_json::Value;

use crate::config::JwtConfig;
use crate::errors::JwtError;
use crate::payload::{Claims, number};

/// The algorithms jwt-auth supports that this port signs with, by `JWT_ALGO` name.
fn algorithm(name: &str) -> laravel::Result<Algorithm> {
    Ok(match name {
        "HS256" => Algorithm::HS256,
        "HS384" => Algorithm::HS384,
        "HS512" => Algorithm::HS512,
        "RS256" => Algorithm::RS256,
        "RS384" => Algorithm::RS384,
        "RS512" => Algorithm::RS512,
        "ES256" => Algorithm::ES256,
        "ES384" => Algorithm::ES384,
        "ES512" => return Err(laravel::Error::msg("ES512 is signed by the es512 module")),
        _ => return Err(JwtError::jwt("The given algorithm could not be found").into()),
    })
}

/// The minimum HMAC key lengths, in bits, that lcobucci/jwt 5 enforces.
fn minimum_bits(algorithm: Algorithm) -> Option<usize> {
    match algorithm {
        Algorithm::HS256 => Some(256),
        Algorithm::HS384 => Some(384),
        Algorithm::HS512 => Some(512),
        _ => None,
    }
}

fn is_asymmetric(algorithm: Algorithm) -> bool {
    minimum_bits(algorithm).is_none()
}

/// PHP's falsy check on a configured string: `null`, `""`, and `"0"` count as not set.
fn configured(value: Option<&String>) -> Option<&str> {
    value
        .map(String::as_str)
        .filter(|value| !value.is_empty() && *value != "0")
}

/// A key's PEM contents, reading a `file://` path as OpenSSL does for lcobucci/jwt.
fn pem(contents: &str) -> laravel::Result<Vec<u8>> {
    match contents.strip_prefix("file://") {
        Some(path) => std::fs::read(path)
            .map_err(|error| JwtError::jwt(format!("Could not read the key file `{path}`: {error}")).into()),
        None => Ok(contents.as_bytes().to_vec()),
    }
}

/// The keys for the configured algorithm. As lcobucci/jwt's configuration is built with both
/// keys, an asymmetric algorithm needs both the private and the public key set.
struct Keys {
    algorithm: Algorithm,
    encoding: EncodingKey,
    decoding: DecodingKey,
}

impl Keys {
    fn from_config(config: &JwtConfig) -> laravel::Result<Self> {
        let algorithm = algorithm(&config.algo)?;

        if !is_asymmetric(algorithm) {
            let Some(secret) = configured(config.secret.as_ref()) else {
                return Err(JwtError::jwt("Secret is not set.").into());
            };

            return Ok(Self {
                algorithm,
                encoding: EncodingKey::from_secret(secret.as_bytes()).map_err(key_error)?,
                decoding: DecodingKey::from_secret(secret.as_bytes()).map_err(key_error)?,
            });
        }

        let Some(private) = configured(config.private_key.as_ref()) else {
            return Err(JwtError::jwt("Private key is not set.").into());
        };
        let Some(public) = configured(config.public_key.as_ref()) else {
            return Err(JwtError::jwt("Public key is not set.").into());
        };

        let (private, public) = (pem(private)?, pem(public)?);
        let passphrase = configured(config.passphrase.as_ref());
        let (encoding, decoding) = if let Some(passphrase) = passphrase {
            let encoding = encrypted_encoding_key(algorithm, &private, passphrase)?;
            let decoding = if matches!(algorithm, Algorithm::ES256 | Algorithm::ES384) {
                DecodingKey::from_ec_pem(&public).map_err(key_error)?
            } else {
                DecodingKey::from_rsa_pem(&public).map_err(key_error)?
            };
            (encoding, decoding)
        } else if matches!(algorithm, Algorithm::ES256 | Algorithm::ES384) {
            (
                ec_encoding_key(algorithm, &private)?,
                DecodingKey::from_ec_pem(&public).map_err(key_error)?,
            )
        } else {
            (
                EncodingKey::from_rsa_pem(&private).map_err(key_error)?,
                DecodingKey::from_rsa_pem(&public).map_err(key_error)?,
            )
        };

        Ok(Self {
            algorithm,
            encoding,
            decoding,
        })
    }

    /// Fails as lcobucci/jwt 5 does for an HMAC secret shorter than the hash.
    fn check_length(&self, config: &JwtConfig) -> Result<(), String> {
        let Some(minimum) = minimum_bits(self.algorithm) else {
            return Ok(());
        };
        let bits = config.secret.as_ref().map_or(0, |secret| secret.len() * 8);

        if bits < minimum {
            return Err(format!(
                "Key provided is shorter than {minimum} bits, only {bits} bits provided"
            ));
        }

        Ok(())
    }
}

/// The private key of an ES* algorithm. `jsonwebtoken` reads only PKCS#8 keys
/// (`BEGIN PRIVATE KEY`), while lcobucci/jwt, through OpenSSL, also reads the SEC1 keys
/// (`BEGIN EC PRIVATE KEY`) that `openssl ecparam -genkey` writes, so those are converted.
fn ec_encoding_key(algorithm: Algorithm, private: &[u8]) -> laravel::Result<EncodingKey> {
    use p256::pkcs8::EncodePrivateKey;

    let text = String::from_utf8_lossy(private);
    if !text.contains("BEGIN EC PRIVATE KEY") {
        return EncodingKey::from_ec_pem(private).map_err(key_error);
    }

    let invalid = |_| JwtError::jwt("Could not create token: InvalidKeyFormat");
    let der = if algorithm == Algorithm::ES256 {
        p256::SecretKey::from_sec1_pem(&text).map_err(invalid)?.to_pkcs8_der()
    } else {
        p384::SecretKey::from_sec1_pem(&text).map_err(invalid)?.to_pkcs8_der()
    }
    .map_err(|_| JwtError::jwt("Could not create token: InvalidKeyFormat"))?;

    Ok(EncodingKey::from_ec_der(der.as_bytes()))
}

/// A private key encrypted with `JWT_PASSPHRASE`, as OpenSSL reads it for lcobucci/jwt. The key
/// must be an encrypted PKCS#8 key (`BEGIN ENCRYPTED PRIVATE KEY`), which `openssl genpkey` and
/// OpenSSL 3's `genrsa` write.
fn encrypted_encoding_key(algorithm: Algorithm, private: &[u8], passphrase: &str) -> laravel::Result<EncodingKey> {
    use pkcs8::{DecodePrivateKey, EncodePrivateKey};
    use rsa::pkcs1::EncodeRsaPrivateKey;

    let text = String::from_utf8_lossy(private);
    let unparsable = || -> laravel::Error {
        JwtError::jwt("Could not create token: It was not possible to parse your key, reason: wrong passphrase or not an encrypted PKCS#8 key").into()
    };
    match algorithm {
        Algorithm::ES256 => {
            let key = p256::SecretKey::from_pkcs8_encrypted_pem(&text, passphrase).map_err(|_| unparsable())?;
            let der = key.to_pkcs8_der().map_err(|_| unparsable())?;
            Ok(EncodingKey::from_ec_der(der.as_bytes()))
        }
        Algorithm::ES384 => {
            let key = p384::SecretKey::from_pkcs8_encrypted_pem(&text, passphrase).map_err(|_| unparsable())?;
            let der = key.to_pkcs8_der().map_err(|_| unparsable())?;
            Ok(EncodingKey::from_ec_der(der.as_bytes()))
        }
        _ => {
            let key = rsa::PrivateKey::from_pkcs8_encrypted_pem(&text, passphrase).map_err(|_| unparsable())?;
            let der = key.to_pkcs1_der().map_err(|_| unparsable())?;
            Ok(EncodingKey::from_rsa_der(der.as_bytes()))
        }
    }
}

fn key_error(error: jsonwebtoken::errors::Error) -> laravel::Error {
    JwtError::jwt(format!("Could not create token: {error}")).into()
}

/// Signs the claims into a token: `Lcobucci::encode`.
pub(crate) fn encode(claims: &Claims, config: &JwtConfig) -> laravel::Result<String> {
    if config.algo == "ES512" {
        let mut body = serde_json::Map::new();
        for (name, value) in claims {
            body.insert(name.clone(), for_builder(name, value));
        }
        let (private, _) = es512_keys(config)?;
        return crate::es512::encode(&body, &private, configured(config.passphrase.as_ref()));
    }

    let keys = Keys::from_config(config)?;
    keys.check_length(config)
        .map_err(|message| JwtError::jwt(format!("Could not create token: {message}")))?;

    let mut body = serde_json::Map::new();
    for (name, value) in claims {
        body.insert(name.clone(), for_builder(name, value));
    }

    jsonwebtoken::encode(&Header::new(keys.algorithm), &body, &keys.encoding)
        .map_err(|error| JwtError::jwt(format!("Could not create token: {error}")).into())
}

/// A claim as lcobucci/jwt's builder writes it: the string claims as strings, as PHP converts
/// `$builder->relatedTo(1)` to `"1"`, the dates as whole seconds, and a single audience as a
/// string.
fn for_builder(name: &str, value: &Value) -> Value {
    match (name, value) {
        ("sub" | "iss" | "jti", Value::Number(number)) => Value::String(number.to_string()),
        ("sub" | "iss" | "jti", Value::Bool(true)) => Value::String("1".to_owned()),
        ("sub" | "iss" | "jti", Value::Bool(false)) => Value::String(String::new()),
        ("iat" | "exp" | "nbf", _) => {
            number(value).map_or_else(|| value.clone(), |seconds| Value::from(seconds as i64))
        }
        ("aud", Value::Array(audiences)) if audiences.len() == 1 => audiences[0].clone(),
        _ => value.clone(),
    }
}

/// Verifies the token's signature and returns its claims: `Lcobucci::decode`. The claims' times
/// and the blacklist are checked afterwards, by the payload and the manager.
/// The PEM keys of an ES512 configuration, both required as for the other asymmetric ones.
fn es512_keys(config: &JwtConfig) -> laravel::Result<(Vec<u8>, Vec<u8>)> {
    let Some(private) = configured(config.private_key.as_ref()) else {
        return Err(JwtError::jwt("Private key is not set.").into());
    };
    let Some(public) = configured(config.public_key.as_ref()) else {
        return Err(JwtError::jwt("Public key is not set.").into());
    };
    Ok((pem(private)?, pem(public)?))
}

pub(crate) fn decode(token: &str, config: &JwtConfig) -> laravel::Result<Claims> {
    let raw = if config.algo == "ES512" {
        let (_, public) = es512_keys(config)?;
        crate::es512::decode(token, &public)?
    } else {
        decode_with_keys(token, config)?
    };
    claims_from(raw)
}

fn decode_with_keys(token: &str, config: &JwtConfig) -> laravel::Result<serde_json::Map<String, Value>> {
    let keys = Keys::from_config(config)?;
    // lcobucci/jwt 5 throws its own exception here, which isn't a `JWTException`...
    keys.check_length(config).map_err(laravel::Error::msg)?;

    let mut validation = Validation::new(keys.algorithm);
    validation.required_spec_claims.clear();
    validation.validate_exp = false;
    validation.validate_nbf = false;
    validation.validate_aud = false;

    let data = jsonwebtoken::decode::<serde_json::Map<String, Value>>(token, &keys.decoding, &validation).map_err(
        |error| -> laravel::Error {
            match error.kind() {
                ErrorKind::InvalidSignature | ErrorKind::InvalidAlgorithm | ErrorKind::InvalidAlgorithmName => {
                    JwtError::invalid("Token Signature could not be verified.").into()
                }
                ErrorKind::InvalidToken | ErrorKind::Base64(_) | ErrorKind::Json(_) | ErrorKind::Utf8(_) => {
                    JwtError::invalid(format!("Could not decode token: {error}")).into()
                }
                _ => JwtError::jwt(format!("Could not decode token: {error}")).into(),
            }
        },
    )?;

    Ok(data.claims)
}

/// The claims as jwt-auth reads them back from lcobucci/jwt.
fn claims_from(raw: serde_json::Map<String, Value>) -> laravel::Result<Claims> {
    let mut claims = Claims::new();
    for (name, value) in raw {
        let value = match name.as_str() {
            // lcobucci/jwt parses the dates, and jwt-auth reads them back as whole seconds...
            "iat" | "exp" | "nbf" => match number(&value) {
                Some(seconds) => Value::from(seconds.floor() as i64),
                None => {
                    return Err(JwtError::invalid(format!(
                        "Could not decode token: Value is not in the allowed date format: {}",
                        value.as_str().map_or_else(|| value.to_string(), str::to_owned)
                    ))
                    .into());
                }
            },
            // ...and always gives the audience as a list.
            "aud" if value.is_string() => Value::Array(vec![value]),
            _ => value,
        };
        claims.insert(name, value);
    }

    Ok(claims)
}

/// Checks a token's structure before anything else reads it: `TokenValidator`.
pub(crate) fn check_structure(token: &str) -> Result<(), JwtError> {
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 {
        return Err(JwtError::invalid("Wrong number of segments"));
    }

    let trimmed: Vec<&str> = parts
        .iter()
        .map(|part| php_trim(part))
        .filter(|part| !part.is_empty())
        .collect();
    if trimmed.len() != 3 || trimmed.join(".") != token {
        return Err(JwtError::invalid("Malformed token"));
    }

    Ok(())
}

/// PHP's `trim`, which strips spaces, tabs, newlines, carriage returns, NUL bytes, and vertical tabs.
pub(crate) fn php_trim(value: &str) -> &str {
    value.trim_matches([' ', '\t', '\n', '\r', '\0', '\x0B'])
}

#[cfg(test)]
mod tests {
    use super::{check_structure, for_builder};
    use crate::errors::JwtError;
    use serde_json::json;

    #[test]
    fn the_token_structure_is_checked() {
        assert_eq!(check_structure("a.b.c"), Ok(()));
        assert_eq!(
            check_structure("a.b"),
            Err(JwtError::invalid("Wrong number of segments"))
        );
        assert_eq!(
            check_structure("a.b.c.d"),
            Err(JwtError::invalid("Wrong number of segments"))
        );
        assert_eq!(check_structure("a..c"), Err(JwtError::invalid("Malformed token")));
        assert_eq!(check_structure("a. b.c"), Err(JwtError::invalid("Malformed token")));
    }

    #[test]
    fn claims_are_written_as_lcobucci_writes_them() {
        assert_eq!(for_builder("sub", &json!(1)), json!("1"));
        assert_eq!(for_builder("jti", &json!("abc")), json!("abc"));
        assert_eq!(for_builder("exp", &json!("1700000000")), json!(1_700_000_000));
        assert_eq!(for_builder("aud", &json!(["a"])), json!("a"));
        assert_eq!(for_builder("aud", &json!(["a", "b"])), json!(["a", "b"]));
        assert_eq!(for_builder("foo", &json!(1)), json!(1));
    }
}
