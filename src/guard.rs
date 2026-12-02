//! The `jwt` guard: jwt-auth's `JWTGuard`.

use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard};

use laravel::auth::{Authenticatable, Authenticate, AuthenticateVia, RequestGuard, UserProvider};
use laravel::axum::extract::FromRequestParts;
use laravel::axum::http::request::Parts;
use laravel::hash::Password;
use laravel::http::Request;
use serde_json::Value;

use crate::blacklist::Blacklist;
use crate::config;
use crate::errors::JwtError;
use crate::jwt::{Jwt, TokenSource};
use crate::payload::{Claims, Payload};
use crate::subject::JwtSubject;

type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// A [`UserProvider`] without its type, as the guard keeps it.
pub(crate) trait Users<U: Authenticatable>: Send + Sync {
    fn find<'a>(&'a self, id: &'a U::Id) -> BoxFuture<'a, laravel::Result<Option<U>>>;
    fn find_for_login<'a>(&'a self, login: &'a str) -> BoxFuture<'a, laravel::Result<Option<U>>>;
}

impl<P: UserProvider> Users<P::User> for P {
    fn find<'a>(&'a self, id: &'a <P::User as Authenticatable>::Id) -> BoxFuture<'a, laravel::Result<Option<P::User>>> {
        Box::pin(UserProvider::find(self, id))
    }

    fn find_for_login<'a>(&'a self, login: &'a str) -> BoxFuture<'a, laravel::Result<Option<P::User>>> {
        Box::pin(UserProvider::find_for_login(self, login))
    }
}

/// The `jwt` request guard for the user type `U`, which the service provider registers for a
/// user provider: `'driver' => 'jwt'` in `config/auth.php`.
///
/// Protect routes with [`authenticate`], `auth:api`, and use [`JwtGuard`] in handlers to log
/// users in and out, as you would use `auth('api')`.
pub struct Guard<U: Authenticatable> {
    users: Arc<dyn Users<U>>,
}

impl<U: Authenticatable> Guard<U> {
    pub(crate) fn new(users: Arc<dyn Users<U>>) -> Self {
        Self { users }
    }
}

impl<U: Authenticatable> fmt::Debug for Guard<U> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_tuple("Guard")
            .field(&std::any::type_name::<U>())
            .finish()
    }
}

impl<U: JwtSubject> RequestGuard for Guard<U> {
    type User = U;

    async fn user(&self, request: &Request) -> laravel::Result<Option<U>> {
        let guard = match request.extension::<JwtGuard<U>>() {
            Some(guard) => guard.clone(),
            None => JwtGuard::new(Arc::clone(&self.users), request),
        };

        guard.user().await
    }
}

/// The middleware that lets through only requests whose token authenticates a `U` with the
/// `jwt` guard: `auth:api`. A guest gets Laravel's unauthenticated response, a `401` for JSON.
///
/// ```ignore
/// route.middleware(laravel_jwt_auth::authenticate::<User>()).group(|route| {
///     route.get("/me", auth::me);
/// });
/// ```
#[must_use]
pub fn authenticate<U: JwtSubject>() -> AuthenticateVia<Guard<U>> {
    Authenticate::via::<Guard<U>>()
}

struct State<U> {
    jwt: Jwt,
    user: Option<U>,
    last_attempted: Option<U>,
}

/// The `jwt` guard for the current request: what `auth('api')` returns in PHP, with
/// `JWTGuard`'s methods.
///
/// Take it as a handler argument. It reads the token from the `Authorization: Bearer` header,
/// then the `token` query parameter, the `token` route parameter, and the `token` cookie. As an
/// argument it can't read the body, so to accept a `token` field in the body too, take the
/// [`Request`] and call [`JwtGuard::of`].
///
/// ```ignore
/// use laravel_jwt_auth::JwtGuard;
///
/// pub async fn login(guard: JwtGuard<User>, Valid(form): Valid<Login>) -> laravel::Result<Json<Value>> {
///     let Some(token) = guard.attempt(&form.email, &form.password).await? else {
///         laravel::abort!(401, "Unauthorized");
///     };
///
///     Ok(Json(json!({
///         "access_token": token,
///         "token_type": "bearer",
///         "expires_in": guard.factory().get_ttl().unwrap_or_default() * 60,
///     })))
/// }
/// ```
pub struct JwtGuard<U: Authenticatable> {
    users: Arc<dyn Users<U>>,
    state: Arc<Mutex<State<U>>>,
}

impl<U: Authenticatable> Clone for JwtGuard<U> {
    fn clone(&self) -> Self {
        Self {
            users: Arc::clone(&self.users),
            state: Arc::clone(&self.state),
        }
    }
}

impl<U: Authenticatable> fmt::Debug for JwtGuard<U> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("JwtGuard")
            .field("user", &std::any::type_name::<U>())
            .finish_non_exhaustive()
    }
}

impl<U: JwtSubject> JwtGuard<U> {
    fn new(users: Arc<dyn Users<U>>, request: &Request) -> Self {
        Self {
            users,
            state: Arc::new(Mutex::new(State {
                jwt: Jwt::new(request.url(), TokenSource::of(request)),
                user: None,
                last_attempted: None,
            })),
        }
    }

    /// The guard for the request, reading the token from the body's `token` field too. A guard
    /// that a jwt-auth middleware already used on the request is returned as it is.
    ///
    /// # Errors
    ///
    /// Fails when the service provider registered no guard for `U`.
    pub async fn of(request: &Request) -> laravel::Result<Self> {
        if let Some(guard) = request.extension::<Self>() {
            return Ok(guard.clone());
        }

        let guard = laravel::resolve::<Guard<U>>().await?;

        Ok(Self::new(Arc::clone(&guard.users), request))
    }

    fn lock(&self) -> MutexGuard<'_, State<U>> {
        self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn jwt(&self) -> Jwt {
        self.lock().jwt.clone()
    }

    /// The user the token authenticates, or `None`: `$guard->user()`. An invalid, expired, or
    /// blacklisted token, or one whose `prv` claim names another model, gives `None`.
    ///
    /// # Errors
    ///
    /// Fails when the user provider or the cache fails.
    pub async fn user(&self) -> laravel::Result<Option<U>> {
        let jwt = {
            let mut state = self.lock();
            if let Some(user) = &state.user {
                return Ok(Some(user.clone()));
            }
            if state.jwt.get_token().is_none() {
                return Ok(None);
            }
            state.jwt.clone()
        };

        let payload = match jwt.get_payload().await {
            Ok(payload) => payload,
            Err(error) if error.is::<JwtError>() => return Ok(None),
            Err(error) => return Err(error),
        };

        if !subject_matches::<U>(&payload) {
            return Ok(None);
        }

        let user = self.find_by_identifier(&payload["sub"]).await?;
        self.lock().user.clone_from(&user);

        Ok(user)
    }

    /// The user, or a [`JwtError::UserNotDefined`]: `$guard->userOrFail()`.
    ///
    /// # Errors
    ///
    /// Fails without a user, and as [`user`](Self::user) does.
    pub async fn user_or_fail(&self) -> laravel::Result<U> {
        self.user().await?.ok_or_else(|| JwtError::UserNotDefined.into())
    }

    /// Whether the token authenticates a user: `$guard->check()`.
    ///
    /// # Errors
    ///
    /// Fails as [`user`](Self::user) does.
    pub async fn check(&self) -> laravel::Result<bool> {
        Ok(self.user().await?.is_some())
    }

    /// Whether the request is a guest's: `$guard->guest()`.
    ///
    /// # Errors
    ///
    /// Fails as [`user`](Self::user) does.
    pub async fn guest(&self) -> laravel::Result<bool> {
        Ok(self.user().await?.is_none())
    }

    /// The user's ID: `$guard->id()`.
    ///
    /// # Errors
    ///
    /// Fails as [`user`](Self::user) does.
    pub async fn id(&self) -> laravel::Result<Option<U::Id>> {
        Ok(self.user().await?.map(|user| user.auth_id()))
    }

    /// Whether the guard already holds a user, without reading the token: `$guard->hasUser()`.
    pub fn has_user(&self) -> bool {
        self.lock().user.is_some()
    }

    /// The user the guard holds, without reading the token: `$guard->getUser()`.
    pub fn get_user(&self) -> Option<U> {
        self.lock().user.clone()
    }

    /// Sets the guard's user: `$guard->setUser($user)`.
    pub fn set_user(&self, user: U) -> &Self {
        self.lock().user = Some(user);
        self
    }

    /// Forgets the guard's user: `$guard->forgetUser()`.
    pub fn forget_user(&self) -> &Self {
        self.lock().user = None;
        self
    }

    /// The user that [`attempt`](Self::attempt) last looked up: `$guard->getLastAttempted()`.
    pub fn get_last_attempted(&self) -> Option<U> {
        self.lock().last_attempted.clone()
    }

    /// Whether the login and password match a user, without issuing a token:
    /// `$guard->validate($credentials)`.
    ///
    /// # Errors
    ///
    /// Fails when the user provider fails.
    pub async fn validate(&self, login: &str, password: &Password) -> laravel::Result<bool> {
        Ok(self.attempt_with(login, password, false).await?.is_some())
    }

    /// Checks the login and password and, when they match a user, logs the user in and returns
    /// a new token: `$guard->attempt($credentials)`. Returns `None` when they don't match.
    ///
    /// # Errors
    ///
    /// Fails when the user provider fails, or the token can't be signed.
    pub async fn attempt(&self, login: &str, password: &Password) -> laravel::Result<Option<String>> {
        self.attempt_with(login, password, true).await
    }

    async fn attempt_with(&self, login: &str, password: &Password, log_in: bool) -> laravel::Result<Option<String>> {
        let user = self.users.find_for_login(login).await?;
        self.lock().last_attempted.clone_from(&user);

        // A failed attempt takes as long whether or not the user exists, so the time it takes
        // doesn't tell which logins have accounts...
        let Some(hash) = user.as_ref().and_then(U::auth_password) else {
            waste_time(password).await;
            return Ok(None);
        };
        if !laravel::hash::check(password.as_str(), hash).await {
            return Ok(None);
        }
        let Some(user) = user else {
            return Ok(None);
        };

        if !log_in {
            return Ok(Some(String::new()));
        }

        self.login(&user).map(Some)
    }

    /// Issues a token for the user and makes it the guard's token and user:
    /// `$guard->login($user)`.
    ///
    /// # Errors
    ///
    /// Fails when the token can't be signed, such as without a secret.
    pub fn login(&self, user: &U) -> laravel::Result<String> {
        let token = self.jwt().from_subject(user)?;

        let mut state = self.lock();
        state.jwt.set_token(&token)?;
        state.user = Some(user.clone());

        Ok(token)
    }

    /// Logs the user in for this request only, by login and password, without issuing a token:
    /// `$guard->once($credentials)`.
    ///
    /// # Errors
    ///
    /// Fails when the user provider fails.
    pub async fn once(&self, login: &str, password: &Password) -> laravel::Result<bool> {
        if !self.validate(login, password).await? {
            return Ok(false);
        }

        let mut state = self.lock();
        state.user = state.last_attempted.clone();

        Ok(true)
    }

    /// Logs the user with the ID in for this request only: `$guard->onceUsingId($id)`.
    ///
    /// # Errors
    ///
    /// Fails when the user provider fails.
    pub async fn once_using_id(&self, id: &U::Id) -> laravel::Result<bool> {
        let Some(user) = self.users.find(id).await? else {
            return Ok(false);
        };

        self.set_user(user);

        Ok(true)
    }

    /// An alias of [`once_using_id`](Self::once_using_id): `$guard->byId($id)`.
    ///
    /// # Errors
    ///
    /// Fails when the user provider fails.
    pub async fn by_id(&self, id: &U::Id) -> laravel::Result<bool> {
        self.once_using_id(id).await
    }

    /// A token for the user with the ID, or `None` when there's no such user:
    /// `$guard->tokenById($id)`.
    ///
    /// # Errors
    ///
    /// Fails when the user provider fails, or the token can't be signed.
    pub async fn token_by_id(&self, id: &U::Id) -> laravel::Result<Option<String>> {
        let Some(user) = self.users.find(id).await? else {
            return Ok(None);
        };

        self.jwt().from_subject(&user).map(Some)
    }

    /// A token for the user, without changing the guard's token or user: `$guard->fromUser($user)`.
    ///
    /// # Errors
    ///
    /// Fails when the token can't be signed.
    pub fn from_user(&self, user: &U) -> laravel::Result<String> {
        self.jwt().from_subject(user)
    }

    /// The request's token, failing as the guard's `requireToken` does when there's none.
    fn require_token(&self) -> laravel::Result<Jwt> {
        let mut state = self.lock();
        if state.jwt.get_token().is_none() {
            return Err(JwtError::jwt("Token could not be parsed from the request.").into());
        }

        Ok(state.jwt.clone())
    }

    /// Blacklists the token and forgets the user: `$guard->logout($forceForever)`. With
    /// `force_forever`, the token stays blacklisted even after it expires.
    ///
    /// # Errors
    ///
    /// Fails without a token, with an invalid or expired one, when the blacklist is disabled, or
    /// when the cache fails.
    pub async fn logout(&self, force_forever: bool) -> laravel::Result<()> {
        self.require_token()?.invalidate(force_forever).await?;

        let mut state = self.lock();
        state.user = None;
        state.jwt.token = None;

        Ok(())
    }

    /// Issues a new token in place of the current one, which is blacklisted:
    /// `$guard->refresh($forceForever, $resetClaims)`.
    ///
    /// The new token keeps the first token's `iat`, so tokens can only be refreshed within
    /// [`refresh_ttl`](crate::JwtConfig::refresh_ttl) of the first login. With `reset_claims`, it
    /// keeps only `sub`, `prv`, and the [persistent claims](crate::JwtConfig::persistent_claims)
    /// of the current token, and loses the others.
    ///
    /// # Errors
    ///
    /// Fails without a token, with an invalid or blacklisted one, after the refresh TTL, or when
    /// the cache fails.
    pub async fn refresh(&self, force_forever: bool, reset_claims: bool) -> laravel::Result<String> {
        self.require_token()?.refresh(force_forever, reset_claims).await
    }

    /// Blacklists the token: `$guard->invalidate($forceForever)`.
    ///
    /// # Errors
    ///
    /// Fails as [`logout`](Self::logout) does.
    pub async fn invalidate(&self, force_forever: bool) -> laravel::Result<&Self> {
        self.require_token()?.invalidate(force_forever).await?;

        Ok(self)
    }

    /// The token's payload: `$guard->getPayload()`.
    ///
    /// # Errors
    ///
    /// Fails without a token, or with an invalid, expired, or blacklisted one.
    pub async fn get_payload(&self) -> laravel::Result<Payload> {
        self.require_token()?.get_payload().await
    }

    /// An alias of [`get_payload`](Self::get_payload): `$guard->payload()`.
    ///
    /// # Errors
    ///
    /// Fails as [`get_payload`](Self::get_payload) does.
    pub async fn payload(&self) -> laravel::Result<Payload> {
        self.get_payload().await
    }

    /// The value of one of the token's claims: `$guard->getClaim('sub')`.
    ///
    /// # Errors
    ///
    /// Fails as [`get_payload`](Self::get_payload) does.
    pub async fn get_claim(&self, claim: &str) -> laravel::Result<Option<Value>> {
        Ok(self.get_payload().await?.get(claim).cloned())
    }

    /// The current token, read from the request when the guard has none yet:
    /// `$guard->getToken()`. A missing or malformed token gives `None`.
    pub fn get_token(&self) -> Option<String> {
        self.lock().jwt.get_token()
    }

    /// Uses the token instead of the request's: `$guard->setToken($token)`.
    ///
    /// # Errors
    ///
    /// Fails with a [`JwtError::TokenInvalid`] when the token doesn't have three segments.
    pub fn set_token(&self, token: &str) -> laravel::Result<&Self> {
        self.lock().jwt.set_token(token)?;

        Ok(self)
    }

    /// Forgets the current token: `$guard->unsetToken()`.
    pub fn unset_token(&self) -> &Self {
        self.lock().jwt.token = None;
        self
    }

    /// Sets the custom claims that the next tokens issued or refreshed get:
    /// `$guard->claims([...])`.
    pub fn claims(&self, claims: Claims) -> &Self {
        self.lock().jwt.custom_claims = claims;
        self
    }

    /// The custom claims set with [`claims`](Self::claims).
    pub fn get_custom_claims(&self) -> Claims {
        self.lock().jwt.custom_claims.clone()
    }

    /// Sets the TTL in minutes of the next tokens issued: `$guard->setTTL($ttl)`. `None` issues
    /// tokens without an `exp` claim.
    pub fn set_ttl(&self, minutes: Option<u64>) -> &Self {
        self.lock().jwt.ttl = Some(minutes);
        self
    }

    /// The payload factory, for its TTL: `$guard->factory()`.
    pub fn factory(&self) -> Factory<'_, U> {
        Factory { guard: self }
    }

    /// The blacklist: `$guard->blacklist()`.
    pub fn blacklist(&self) -> Blacklist {
        Blacklist::new()
    }

    /// Whether the token's `prv` claim, if it has one, is the hash of the model:
    /// `$guard->checkSubjectModel($model)`.
    ///
    /// # Errors
    ///
    /// Fails as [`get_payload`](Self::get_payload) does.
    pub async fn check_subject_model(&self, model: &str) -> laravel::Result<bool> {
        self.require_token()?.check_subject_model(model).await
    }

    /// The user whose identifier is the `sub` claim. PHP-issued tokens hold the ID as a string,
    /// such as `"1"`, so a string is also read as JSON for a numeric ID type.
    async fn find_by_identifier(&self, sub: &Value) -> laravel::Result<Option<U>> {
        let id = serde_json::from_value::<U::Id>(sub.clone()).ok().or_else(|| match sub {
            Value::String(text) => serde_json::from_str::<U::Id>(text).ok(),
            Value::Number(number) => serde_json::from_value::<U::Id>(Value::String(number.to_string())).ok(),
            _ => None,
        });

        match id {
            Some(id) => self.users.find(&id).await,
            None => Ok(None),
        }
    }

    /// Authenticates the request's token for jwt-auth's middleware: `$auth->parseToken()->authenticate()`.
    /// Returns the user, or `None` when no user has the token's `sub`.
    pub(crate) async fn authenticate_token(&self) -> laravel::Result<Option<U>> {
        let jwt = {
            let mut state = self.lock();
            state.jwt.parse_token()?;
            state.jwt.clone()
        };

        let payload = jwt.get_payload().await?;

        // A token locked to another model has no user of this one, even when that model has a
        // row with the same ID...
        if !subject_matches::<U>(&payload) {
            return Ok(None);
        }

        let user = self.find_by_identifier(&payload["sub"]).await?;
        self.lock().user.clone_from(&user);

        Ok(user)
    }

    /// Refreshes the request's token for jwt-auth's middleware: `$auth->parseToken()->refresh()`.
    pub(crate) async fn refresh_request_token(&self) -> laravel::Result<String> {
        let jwt = {
            let mut state = self.lock();
            state.jwt.parse_token()?;
            state.jwt.clone()
        };

        jwt.refresh(false, false).await
    }

    /// Whether the request has a token: `$parser->hasToken()`.
    pub(crate) fn has_token(&self) -> bool {
        self.lock().jwt.source.parse().is_some()
    }
}

/// Spends the time a password check takes, for a login without a user or a password hash to check
/// the password against.
async fn waste_time(password: &Password) {
    let password = password.as_str();
    let mut end = password.len().min(laravel::hash::MAX_PASSWORD_BYTES);
    while !password.is_char_boundary(end) {
        end -= 1;
    }

    let _ = laravel::hash::make(&password[..end]).await;
}

/// Whether the payload's `prv` claim, if any, is the hash of `U`'s model: the guard's
/// `validateSubject`.
fn subject_matches<U: JwtSubject>(payload: &Payload) -> bool {
    match payload.get("prv") {
        None | Some(Value::Null) => true,
        Some(Value::String(prv)) => *prv == crate::jwt::hash_subject_model(&U::jwt_subject_model()),
        Some(_) => false,
    }
}

/// The payload factory's settings for a guard: what `$guard->factory()` returns.
pub struct Factory<'a, U: Authenticatable> {
    guard: &'a JwtGuard<U>,
}

impl<U: JwtSubject> Factory<'_, U> {
    /// The TTL in minutes of the tokens the guard issues, or `None` for tokens that don't
    /// expire: `$factory->getTTL()`.
    pub fn get_ttl(&self) -> Option<u64> {
        self.guard.lock().jwt.ttl(&config::current())
    }

    /// Sets the TTL in minutes: `$factory->setTTL($ttl)`.
    pub fn set_ttl(&self, minutes: Option<u64>) -> &Self {
        self.guard.set_ttl(minutes);
        self
    }
}

impl<U: Authenticatable> fmt::Debug for Factory<'_, U> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_struct("Factory").finish_non_exhaustive()
    }
}

impl<U: JwtSubject, S: Send + Sync> FromRequestParts<S> for JwtGuard<U> {
    type Rejection = laravel::Error;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        if let Some(guard) = parts.extensions.get::<Self>() {
            return Ok(guard.clone());
        }

        let request = Request::from_http(laravel::axum::http::Request::from_parts(
            parts.clone(),
            laravel::axum::body::Body::empty(),
        ));
        let guard = Self::of(&request).await?;
        parts.extensions.insert(guard.clone());

        Ok(guard)
    }
}
