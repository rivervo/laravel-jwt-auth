//! JSON Web Token authentication for Laravel Rust.
//!
//! A community port of [tymon/jwt-auth](https://github.com/tymondesigns/jwt-auth) 2.3.1 by
//! Rivervo. See the README for installation and usage.

mod auth;
mod blacklist;
mod codec;
mod config;
mod console;
mod errors;
mod es512;
mod guard;
pub mod http;
mod jwt;
mod parser;
mod payload;
mod provider;
mod subject;

pub use auth::{JwtAuth, JwtFactory, decode_token};
pub use blacklist::Blacklist;
pub use config::JwtConfig;
pub use console::secret;
pub use errors::{JwtError, JwtResult};
pub use guard::{Factory, Guard, JwtGuard, authenticate};
pub use parser::{ParserConfig, TokenParser};
pub use payload::{Claims, CustomClaim, Payload};
pub use provider::JwtAuthServiceProvider;
pub use subject::JwtSubject;
