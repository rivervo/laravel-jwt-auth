//! jwt-auth's route middleware: `jwt.auth`, `jwt.check`, `jwt.refresh`, and `jwt.renew`.

use std::fmt;
use std::marker::PhantomData;

use laravel::auth::Authenticate as AuthenticateUsers;
use laravel::http::{HeaderValue, Middleware, Next, Request, Response, header};

use crate::errors::{JwtError, unauthorized};
use crate::guard::{Guard, JwtGuard};
use crate::subject::JwtSubject;

macro_rules! middleware {
    ($(#[$meta:meta])* $name:ident) => {
        $(#[$meta])*
        pub struct $name<U>(PhantomData<fn() -> U>);

        impl<U> $name<U> {
            /// The middleware.
            pub fn new() -> Self {
                Self(PhantomData)
            }
        }

        impl<U> Default for $name<U> {
            fn default() -> Self {
                Self::new()
            }
        }

        impl<U> Clone for $name<U> {
            fn clone(&self) -> Self {
                Self::new()
            }
        }

        impl<U> fmt::Debug for $name<U> {
            fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.debug_tuple(stringify!($name)).field(&std::any::type_name::<U>()).finish()
            }
        }
    };
}

middleware!(
    /// Lets through only requests whose token authenticates a `U`: `jwt.auth`. Otherwise it
    /// responds with a `401` and `WWW-Authenticate: jwt-auth`, whose message says why, such as
    /// "Token not provided", "Token has expired", or "User not found".
    ///
    /// ```ignore
    /// route.middleware(laravel_jwt_auth::http::Authenticate::<User>::new()).group(|route| {
    ///     route.get("/me", auth::me);
    /// });
    /// ```
    ///
    /// Like jwt-auth's middleware, it finds the user by the token's `sub` claim without checking
    /// the `prv` claim; the [guard](crate::authenticate) checks both.
    Authenticate
);

middleware!(
    /// Authenticates the request when it has a valid token, and lets every request through:
    /// `jwt.check`.
    Check
);

middleware!(
    /// Refreshes the request's token before the handler runs, and sends the new token back in
    /// the response's `Authorization: Bearer` header: `jwt.refresh`. It doesn't authenticate the
    /// request, and responds with a `401` when the token can't be refreshed.
    RefreshToken
);

middleware!(
    /// Authenticates the request as [`Authenticate`] does, then refreshes the token after the
    /// handler runs and sends the new one back in the response's `Authorization: Bearer` header:
    /// `jwt.renew`.
    AuthenticateAndRenew
);

/// The request's guard, shared with the handler through the request.
async fn guard_for<U: JwtSubject>(request: &mut Request) -> laravel::Result<JwtGuard<U>> {
    request.load_input().await?;

    let guard = JwtGuard::<U>::of(request).await?;
    request.extensions_mut().insert(guard.clone());

    Ok(guard)
}

/// Converts jwt-auth's exceptions to the `401` that `BaseMiddleware` throws, keeping others.
fn to_unauthorized(error: laravel::Error) -> laravel::Error {
    match error.downcast_ref::<JwtError>() {
        Some(jwt) => unauthorized(jwt.to_string()),
        None => error,
    }
}

/// `BaseMiddleware::authenticate`.
async fn authenticate<U: JwtSubject>(guard: &JwtGuard<U>) -> laravel::Result<()> {
    if !guard.has_token() {
        return Err(unauthorized("Token not provided"));
    }

    match guard.authenticate_token().await {
        Ok(Some(_)) => Ok(()),
        Ok(None) => Err(unauthorized("User not found")),
        Err(error) => Err(to_unauthorized(error)),
    }
}

/// Runs the rest of the stack through Laravel's `Authenticate::via`, which hands the guard's
/// user to `Auth`, `Authenticated`, and `request.user()`.
async fn run_authenticated<U: JwtSubject>(request: Request, next: Next) -> laravel::Result<Response> {
    AuthenticateUsers::via::<Guard<U>>().handle(request, next).await
}

fn with_token(mut response: Response, token: &str) -> laravel::Result<Response> {
    let value =
        HeaderValue::from_str(&format!("Bearer {token}")).map_err(|error| laravel::Error::msg(error.to_string()))?;
    response.headers_mut().insert(header::AUTHORIZATION, value);

    Ok(response)
}

impl<U: JwtSubject> Middleware for Authenticate<U> {
    async fn handle(&self, mut request: Request, next: Next) -> laravel::Result<Response> {
        let guard = guard_for::<U>(&mut request).await?;
        authenticate(&guard).await?;

        run_authenticated::<U>(request, next).await
    }
}

impl<U: JwtSubject> Middleware for Check<U> {
    async fn handle(&self, mut request: Request, next: Next) -> laravel::Result<Response> {
        let guard = guard_for::<U>(&mut request).await?;

        if guard.has_token() && matches!(guard.authenticate_token().await, Ok(Some(_))) {
            return run_authenticated::<U>(request, next).await;
        }

        Ok(next.run(request).await)
    }
}

impl<U: JwtSubject> Middleware for RefreshToken<U> {
    async fn handle(&self, mut request: Request, next: Next) -> laravel::Result<Response> {
        let guard = guard_for::<U>(&mut request).await?;
        if !guard.has_token() {
            return Err(unauthorized("Token not provided"));
        }

        let token = guard.refresh_request_token().await.map_err(to_unauthorized)?;
        let response = next.run(request).await;

        with_token(response, &token)
    }
}

impl<U: JwtSubject> Middleware for AuthenticateAndRenew<U> {
    async fn handle(&self, mut request: Request, next: Next) -> laravel::Result<Response> {
        let guard = guard_for::<U>(&mut request).await?;
        authenticate(&guard).await?;

        let response = run_authenticated::<U>(request, next).await?;
        let token = guard.refresh(false, false).await?;

        with_token(response, &token)
    }
}
