//! jwt-auth's exceptions.

/// An error from jwt-auth: one of the package's exceptions, which all extend `JWTException` in PHP.
///
/// Like an exception that Laravel doesn't know, a `JwtError` that reaches the error handler renders
/// as a `500`. The middleware ([`Authenticate`](crate::http::Authenticate) and friends) catch them
/// and respond with a `401` instead, as jwt-auth's middleware throw an
/// `UnauthorizedHttpException`.
///
/// Check for a kind as you would `catch (TokenExpiredException $e)`:
///
/// ```ignore
/// match guard.payload().await {
///     Err(JwtError::TokenExpired(_)) => { /* ... */ }
///     Err(error) if error.is_token_invalid() => { /* TokenInvalidException and TokenBlacklistedException */ }
///     _ => {}
/// }
/// ```
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum JwtError {
    /// `JWTException`: the base exception, such as when no token could be parsed from the request.
    #[error("{0}")]
    Jwt(String),
    /// `TokenExpiredException`: the token's `exp` has passed, or its `iat` is older than the
    /// refresh TTL when refreshing.
    #[error("{0}")]
    TokenExpired(String),
    /// `TokenInvalidException`: the token is malformed, its signature doesn't verify, or one of
    /// its claims is invalid.
    #[error("{0}")]
    TokenInvalid(String),
    /// `TokenBlacklistedException`: the token was invalidated. A `TokenInvalidException` in PHP.
    #[error("{0}")]
    TokenBlacklisted(String),
    /// `InvalidClaimException`: a claim was given a value it can't hold.
    #[error("Invalid value provided for claim [{0}]")]
    InvalidClaim(String),
    /// `UserNotDefinedException`: [`user_or_fail`](crate::JwtGuard::user_or_fail) found no user.
    #[error("An error occurred")]
    UserNotDefined,
}

impl JwtError {
    /// Whether PHP would catch the error as a `TokenInvalidException`: an invalid or a
    /// blacklisted token.
    pub fn is_token_invalid(&self) -> bool {
        matches!(self, Self::TokenInvalid(_) | Self::TokenBlacklisted(_))
    }

    pub(crate) fn jwt(message: impl Into<String>) -> Self {
        Self::Jwt(message.into())
    }

    pub(crate) fn invalid(message: impl Into<String>) -> Self {
        Self::TokenInvalid(message.into())
    }

    pub(crate) fn expired(message: impl Into<String>) -> Self {
        Self::TokenExpired(message.into())
    }
}

/// A result whose error is a [`JwtError`].
pub type JwtResult<T> = Result<T, JwtError>;

/// The `401` that jwt-auth's middleware respond with: Symfony's
/// `UnauthorizedHttpException('jwt-auth', $message)`, which sets `WWW-Authenticate: jwt-auth`.
pub(crate) fn unauthorized(message: impl Into<String>) -> laravel::Error {
    laravel::abort_with(401, message.into()).with_header("www-authenticate", "jwt-auth")
}
