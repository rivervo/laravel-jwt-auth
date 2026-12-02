//! The `JWTSubject` contract.

use std::borrow::Cow;

use laravel::auth::Authenticatable;
use serde_json::Value;

use crate::payload::Claims;

/// A user that tokens can be issued for: jwt-auth's `JWTSubject`.
///
/// ```ignore
/// use laravel_jwt_auth::{Claims, JwtSubject};
///
/// impl JwtSubject for User {
///     fn get_jwt_custom_claims(&self) -> Claims {
///         Claims::from([("role".to_owned(), self.role.clone().into())])
///     }
/// }
/// ```
///
/// The defaults match the `getJWTIdentifier` and `getJWTCustomClaims` that most PHP models
/// write: the user's ID and no custom claims.
pub trait JwtSubject: Authenticatable {
    /// The identifier stored in the token's `sub` claim: `getJWTIdentifier()`. The guard finds
    /// the user by it, so it must be the user's [`auth_id`](Authenticatable::auth_id), which is
    /// the default.
    fn get_jwt_identifier(&self) -> Value {
        serde_json::to_value(self.auth_id()).unwrap_or(Value::Null)
    }

    /// Claims added to the user's tokens: `getJWTCustomClaims()`.
    fn get_jwt_custom_claims(&self) -> Claims {
        Claims::new()
    }

    /// The model name whose SHA-1 hash is the token's `prv` claim, the way PHP hashes the
    /// model's class name. It defaults to the Rust type's name. To accept tokens issued by a PHP
    /// application, return the PHP class name, such as `App\Models\User`.
    fn jwt_subject_model() -> Cow<'static, str>
    where
        Self: Sized,
    {
        Cow::Borrowed(std::any::type_name::<Self>())
    }
}
