# Changelog

All notable changes to this package are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow [Semantic Versioning](https://semver.org/).

## Unreleased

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
