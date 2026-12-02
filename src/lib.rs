//! JSON Web Token authentication for Laravel Rust.
//!
//! A community port of [tymon/jwt-auth](https://github.com/tymondesigns/jwt-auth) 2.3.1 by
//! Rivervo. See the README for installation and usage.

mod blacklist;
mod codec;
mod config;
mod console;
mod errors;
mod guard;
pub mod http;
mod jwt;
mod payload;
mod provider;
mod subject;

pub use blacklist::Blacklist;
pub use config::JwtConfig;
pub use console::secret;
pub use errors::{JwtError, JwtResult};
pub use guard::{Factory, Guard, JwtGuard, authenticate};
pub use payload::{Claims, Payload};
pub use provider::JwtAuthServiceProvider;
pub use subject::JwtSubject;
