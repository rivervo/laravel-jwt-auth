//! Where tokens are read from: jwt-auth's `Http\Parser\Parser` and its parsers.

use std::fmt;
use std::sync::Arc;

use laravel::http::Request;

/// A parser of your own, which reads a token from the request.
pub type CustomParser = Arc<dyn Fn(&Request) -> Option<String> + Send + Sync>;

/// One of jwt-auth's parsers: `AuthHeaders`, `QueryString`, `InputSource`, `RouteParams` and
/// `Cookies`, or one of your own.
#[derive(Clone)]
pub enum TokenParser {
    /// The `Authorization: Bearer <token>` header: `AuthHeaders`.
    AuthHeaders,
    /// The query string's `?token=`: `QueryString`.
    QueryString,
    /// The request input's `token` field: `InputSource`.
    InputSource,
    /// The route's `{token}` parameter: `RouteParams`.
    RouteParams,
    /// The `token` cookie: `Cookies`.
    Cookies,
    /// A parser of your own: `addParser`.
    Custom(CustomParser),
}

impl TokenParser {
    /// A parser of your own, which reads a token from the request.
    pub fn custom(parse: impl Fn(&Request) -> Option<String> + Send + Sync + 'static) -> Self {
        Self::Custom(Arc::new(parse))
    }
}

impl fmt::Debug for TokenParser {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::AuthHeaders => "AuthHeaders",
            Self::QueryString => "QueryString",
            Self::InputSource => "InputSource",
            Self::RouteParams => "RouteParams",
            Self::Cookies => "Cookies",
            Self::Custom(_) => "Custom",
        })
    }
}

/// The parser chain and its settings: jwt-auth's `Parser`, configured with `setChain`,
/// `setKey`, `setHeaderName`, `setHeaderPrefix` and `addParser`.
///
/// ```ignore
/// use laravel_jwt_auth::{JwtConfig, TokenParser};
///
/// Application::configure()
///     .with_config(|config, _| {
///         let parser = &mut config.section_mut::<JwtConfig>().parser;
///         parser.set_key("access_token").set_header_prefix("JWT");
///         parser.add_parser(TokenParser::custom(|request| request.header("x-token").map(str::to_owned)));
///     })
/// ```
#[derive(Debug, Clone)]
pub struct ParserConfig {
    /// The parsers, tried in order: `setChain`.
    pub chain: Vec<TokenParser>,
    /// The key of the query string, input, route and cookie parsers: `setKey`. `token`.
    pub key: String,
    /// The header the token is read from: `setHeaderName`. `authorization`.
    pub header_name: String,
    /// The header's prefix: `setHeaderPrefix`. `bearer`, ignoring case.
    pub header_prefix: String,
}

impl Default for ParserConfig {
    fn default() -> Self {
        Self {
            chain: vec![
                TokenParser::AuthHeaders,
                TokenParser::QueryString,
                TokenParser::InputSource,
                TokenParser::RouteParams,
                TokenParser::Cookies,
            ],
            key: "token".to_owned(),
            header_name: "authorization".to_owned(),
            header_prefix: "bearer".to_owned(),
        }
    }
}

impl ParserConfig {
    /// Replaces the chain: `setChain`.
    pub fn set_chain(&mut self, chain: Vec<TokenParser>) -> &mut Self {
        self.chain = chain;
        self
    }

    /// Adds a parser at the end of the chain: `addParser`.
    pub fn add_parser(&mut self, parser: TokenParser) -> &mut Self {
        self.chain.push(parser);
        self
    }

    /// Sets the key of every key-based parser: `setKey`.
    pub fn set_key(&mut self, key: impl Into<String>) -> &mut Self {
        self.key = key.into();
        self
    }

    /// Sets the header name: `setHeaderName`.
    pub fn set_header_name(&mut self, name: impl Into<String>) -> &mut Self {
        self.header_name = name.into();
        self
    }

    /// Sets the header prefix: `setHeaderPrefix`.
    pub fn set_header_prefix(&mut self, prefix: impl Into<String>) -> &mut Self {
        self.header_prefix = prefix.into();
        self
    }
}
