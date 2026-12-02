//! ES512 tokens: ECDSA with P-521 and SHA-512 (RFC 7518), which the `jsonwebtoken` crate has
//! no algorithm for, signed and verified with the `p521` crate. The header and signature are
//! lcobucci/jwt's: `{"typ":"JWT","alg":"ES512"}` and the 132-byte `r || s`.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use p521::ecdsa::signature::{Signer, Verifier};
use p521::ecdsa::{Signature, SigningKey, VerifyingKey};
use serde_json::{Map, Value};

use crate::errors::JwtError;

fn parse_failure() -> laravel::Error {
    JwtError::jwt("Could not create token: It was not possible to parse your key").into()
}

/// The signing key, from a PKCS#8, SEC1, or encrypted PKCS#8 PEM.
fn signing_key(private: &[u8], passphrase: Option<&str>) -> laravel::Result<SigningKey> {
    use p521::pkcs8::DecodePrivateKey;

    let text = String::from_utf8_lossy(private);
    let secret = match passphrase {
        Some(passphrase) => {
            p521::SecretKey::from_pkcs8_encrypted_pem(&text, passphrase).map_err(|_| parse_failure())?
        }
        None if text.contains("BEGIN EC PRIVATE KEY") => {
            p521::SecretKey::from_sec1_pem(&text).map_err(|_| parse_failure())?
        }
        None => p521::SecretKey::from_pkcs8_pem(&text).map_err(|_| parse_failure())?,
    };
    SigningKey::from_bytes(&secret.to_bytes()).map_err(|_| parse_failure())
}

/// Signs the body as an ES512 token.
pub(crate) fn encode(body: &Map<String, Value>, private: &[u8], passphrase: Option<&str>) -> laravel::Result<String> {
    let key = signing_key(private, passphrase)?;
    let header = URL_SAFE_NO_PAD.encode(br#"{"typ":"JWT","alg":"ES512"}"#);
    let payload = URL_SAFE_NO_PAD.encode(serde_json::to_vec(body)?);
    let message = format!("{header}.{payload}");
    let signature: Signature = key.sign(message.as_bytes());
    Ok(format!("{message}.{}", URL_SAFE_NO_PAD.encode(signature.to_bytes())))
}

/// Verifies an ES512 token and returns its claims.
pub(crate) fn decode(token: &str, public: &[u8]) -> laravel::Result<Map<String, Value>> {
    use p521::pkcs8::DecodePublicKey;

    let invalid_signature = || -> laravel::Error { JwtError::invalid("Token Signature could not be verified.").into() };
    let mut parts = token.split('.');
    let (Some(header), Some(payload), Some(signature)) = (parts.next(), parts.next(), parts.next()) else {
        return Err(JwtError::invalid("Could not decode token: Wrong number of segments").into());
    };
    let decode_part = |part: &str| -> laravel::Result<Vec<u8>> {
        URL_SAFE_NO_PAD
            .decode(part)
            .map_err(|error| JwtError::invalid(format!("Could not decode token: {error}")).into())
    };

    let header: Value = serde_json::from_slice(&decode_part(header)?)
        .map_err(|error| JwtError::invalid(format!("Could not decode token: {error}")))?;
    if header["alg"] != "ES512" {
        return Err(invalid_signature());
    }

    let text = String::from_utf8_lossy(public);
    let key = VerifyingKey::from_public_key_pem(&text).map_err(|_| parse_failure())?;
    let signature = Signature::from_slice(&decode_part(signature)?).map_err(|_| invalid_signature())?;
    let message = &token[..token.rfind('.').unwrap_or(0)];
    key.verify(message.as_bytes(), &signature)
        .map_err(|_| invalid_signature())?;

    serde_json::from_slice(&decode_part(payload)?)
        .map_err(|error| JwtError::invalid(format!("Could not decode token: {error}")).into())
}
