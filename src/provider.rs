//! jwt-auth's service provider.

use laravel::auth::UserProvider;
use laravel::config::{Config, Env};
use laravel::container::Registrar;
use laravel::foundation::ServiceProvider;

use crate::guard::Guard;
use crate::subject::JwtSubject;

/// Registers a [`Guard`] for one user provider.
type RegisterGuard = fn(&mut Registrar);

/// Registers jwt-auth's configuration, the `jwt` guards, and the `jwt:secret` command:
/// `LaravelServiceProvider`.
///
/// Register it in `src/app.rs` with the user provider that the `jwt` guard finds users with, as
/// `config/auth.php` gives the `api` guard a provider:
///
/// ```ignore
/// use laravel::model;
/// use laravel_jwt_auth::JwtAuthServiceProvider;
///
/// Application::configure()
///     .with_providers(|providers| {
///         providers.add(JwtAuthServiceProvider::new().guard::<model::Users<User>>());
///     })
/// ```
#[derive(Clone, Default)]
pub struct JwtAuthServiceProvider {
    guards: Vec<RegisterGuard>,
}

impl JwtAuthServiceProvider {
    /// Creates the provider, without guards.
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers the `jwt` guard for the users that provider `P` finds, such as
    /// `model::Users<User>`: a guard with `'driver' => 'jwt'` in `config/auth.php`. Register one
    /// for each user type that logs in with tokens.
    pub fn guard<P>(mut self) -> Self
    where
        P: UserProvider,
        P::User: JwtSubject,
    {
        self.guards.push(|app| {
            app.singleton(async |app| {
                let users = P::__resolve(app).await?;

                Ok(Guard::<P::User>::new(users))
            });
        });
        self
    }
}

impl std::fmt::Debug for JwtAuthServiceProvider {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("JwtAuthServiceProvider")
            .field("guards", &self.guards.len())
            .finish()
    }
}

impl ServiceProvider for JwtAuthServiceProvider {
    fn config(&self, config: &mut Config, env: &Env) {
        config.discover(env!("CARGO_CRATE_NAME"), env);
    }

    fn register(&self, app: &mut Registrar) {
        for register in &self.guards {
            register(app);
        }

        app.discover(env!("CARGO_CRATE_NAME"));
    }
}
