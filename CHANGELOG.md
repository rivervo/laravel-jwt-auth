# Changelog

All notable changes to this package are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow [Semantic Versioning](https://semver.org/).

## 0.7.0 — 2026-12-30

### Changed

- Requires laravel-rust 0.7 (`laravel-rust = "0.7"`), skipping 0.6. The crate needed no code changes. Its `JWTGuard::attempt` checks the password through the user provider and doesn't call Laravel's `attempt`, so laravel-rust 0.6's login throttling doesn't apply to it, as PHP jwt-auth has none. A derived user's new `token_can` method has nothing to do with JWTs: without token scopes it returns `true`. Applications on laravel-rust 0.5 keep using 0.6.x. Applications follow the [laravel-rust upgrade guide](https://github.com/laravel/rust-framework/blob/v0.7.0/docs/upgrade.md), through its 0.6 section.
- Dependency updates in the lockfile, including tokio 1.55.1, reqwest 0.13.6 and thiserror 2.0.27.

## 0.6.0 — 2026-12-24

### Changed

- Requires laravel-rust 0.5 (`laravel-rust = "0.5"`). The crate needed no code changes; it builds no rate-limit keys of its own. Applications on laravel-rust 0.4 keep using 0.5.x. Applications follow the [laravel-rust upgrade guide](https://github.com/laravel/rust-framework/blob/v0.5.0/docs/upgrade.md).
- Dependency updates in the lockfile, including tokio 1.55.0 and libc 0.2.192.

## 0.5.0 — 2026-12-17

### Changed

- Requires laravel-rust 0.4 (`laravel-rust = "0.4"`). Applications on laravel-rust 0.3 keep using 0.4.x. Thanks @MElkmeshi, #7.
- `Guard`'s `RequestGuard::user` takes `&mut Request`, as the trait does in laravel-rust 0.4. Code that calls it directly passes `&mut request`.
- Dependency updates in the lockfile: `indexmap` 2.15.0 (#6), `p521` 0.14.1 (#5).

## 0.4.0 — 2026-12-09

### Changed

- Requires laravel-rust 0.3 (unified database API without sqlx). Applications on laravel-rust 0.2 keep using 0.3.x.

## 0.3.0 — 2026-12-04

- Requires laravel-rust 0.2. Its `laravel::db::migrations!` macro is now declared at module level (`laravel::db::migrations!(fn migrations = "...");`), so applications on laravel-rust 0.1 stay on the previous release.
- sha1 0.11 (#1), base64 0.23 (#3); in the tests, sha2 0.11 (#2) and hmac 0.13 (#4).

## 0.2.2 — 2026-12-02

### Security

- The `Authenticate`, `Check`, and `AuthenticateAndRenew` middleware (`jwt.auth`, `jwt.check`, `jwt.renew`) didn't check the token's `prv` claim, so in an application with more than one subject model, a token issued for one model authenticated the row with the same ID of another. They now check it as the guard does; a token locked to another model gets "User not found". Tokens without `prv` behave as before.
- Refreshing with `reset_claims` dropped the `prv` claim, so the new token was no longer locked to its model. The refreshed token now keeps `prv`.
- `attempt`, `validate`, and `once` returned sooner for a login without an account than for a wrong password, which let the response time reveal which logins have accounts. A failed attempt now takes as long either way.

## 0.2.1 — 2026-12-02

- Fixed: the `InputSource` parser read only the body input, so with a chain that has `InputSource` but not `QueryString`, a `GET` request with `?token=` wasn't authenticated. It now reads `$request->input('token')` as PHP does: the body's field, or else the query string parameter.

## 0.2.0 — 2026-12-02

- `ES512` tokens, signed with the `p521` crate.
- Private keys encrypted with `JWT_PASSPHRASE`.
- `JwtAuth` and `JwtFactory`, the `JWTAuth` and `JWTFactory` facades, and `decode_token`.
- A configurable parser chain (`ParserConfig`, `TokenParser`).
- Custom claims with validators (`CustomClaim`), configurable default claims, and the payload's getters.

## 0.1.0 — 2026-12-02

First release, porting tymon/jwt-auth 2.3.1.
