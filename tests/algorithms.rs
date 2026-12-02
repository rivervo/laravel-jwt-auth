mod common;

use common::{claims, create_user, token_for};
use laravel::testing::prelude::*;
use serde_json::json;

fn key(name: &str) -> String {
    format!("file://{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"))
}

fn app_with(algo: &'static str, private: &str, public: &str) -> Application {
    let (private, public) = (private.to_owned(), public.to_owned());

    common::configure()
        .with_envs([("JWT_ALGO", algo)])
        .with_config(move |config, _| {
            let jwt = config.section_mut::<laravel_jwt_auth::JwtConfig>();
            jwt.private_key = Some(private.clone());
            jwt.public_key = Some(public.clone());
        })
        .create()
}

async fn round_trip(app: &Application, algo: &str) -> laravel::Result<()> {
    create_user("taylor@laravel.com").await?;
    let token = token_for(app, "taylor@laravel.com").await;

    let header = claims(&format!("x.{}", token.split('.').next().unwrap()));
    assert_eq!(header, json!({ "typ": "JWT", "alg": algo }));
    app.get("/api/auth/me")
        .token(&token)
        .await
        .assert_ok()
        .assert_see("taylor@laravel.com");

    Ok(())
}

#[laravel::test]
async fn tokens_can_be_signed_with_rs256() -> laravel::Result<()> {
    let app = app_with("RS256", &key("id_rsa"), &key("id_rsa.pub"));
    app.scope(async || round_trip(&app, "RS256").await).await
}

#[laravel::test]
async fn tokens_can_be_signed_with_rs512_from_pem_contents() -> laravel::Result<()> {
    let private = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/id_rsa"))?;
    let public = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/id_rsa.pub"))?;
    let app = app_with("RS512", &private, &public);
    app.scope(async || round_trip(&app, "RS512").await).await
}

#[laravel::test]
async fn tokens_can_be_signed_with_es256() -> laravel::Result<()> {
    let app = app_with("ES256", &key("id_ecdsa"), &key("id_ecdsa.pub"));
    app.scope(async || round_trip(&app, "ES256").await).await
}

#[laravel::test]
async fn an_asymmetric_algorithm_needs_both_keys() -> laravel::Result<()> {
    let app = app_with("RS256", "", &key("id_rsa.pub"));

    app.scope(async || {
        create_user("taylor@laravel.com").await?;

        app.post("/api/auth/login")
            .json(json!({ "email": "taylor@laravel.com", "password": "password" }))
            .await
            .assert_status(500)
            .assert_see("Private key is not set.");

        Ok(())
    })
    .await
}

#[laravel::test]
async fn an_unknown_algorithm_fails() -> laravel::Result<()> {
    let app = common::configure().with_envs([("JWT_ALGO", "foo")]).create();

    app.scope(async || {
        create_user("taylor@laravel.com").await?;

        app.post("/api/auth/login")
            .json(json!({ "email": "taylor@laravel.com", "password": "password" }))
            .await
            .assert_status(500)
            .assert_see("The given algorithm could not be found");

        Ok(())
    })
    .await
}

#[laravel::test]
async fn tokens_can_be_signed_with_es512() -> laravel::Result<()> {
    let app = app_with("ES512", &key("id_ecdsa521"), &key("id_ecdsa521.pub"));
    app.scope(async || round_trip(&app, "ES512").await).await
}

/// A token signed by another implementation (Python's `cryptography`) verifies, so ES512
/// tokens are interchangeable.
#[test]
fn es512_tokens_signed_elsewhere_verify() {
    let token = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/es512_external.jwt"
    ))
    .unwrap();
    let config = laravel_jwt_auth::JwtConfig {
        algo: "ES512".into(),
        private_key: Some(key("id_ecdsa521")),
        public_key: Some(key("id_ecdsa521.pub")),
        ..laravel_jwt_auth::JwtConfig::default()
    };

    let claims = laravel_jwt_auth::decode_token(token.trim(), &config).unwrap();
    assert_eq!(claims["iss"], json!("external"));

    let tampered = token.trim().replace(".eyJ", ".eyK");
    assert!(laravel_jwt_auth::decode_token(&tampered, &config).is_err());
}

#[laravel::test]
async fn private_keys_may_be_encrypted_with_a_passphrase() -> laravel::Result<()> {
    let app = common::configure()
        .with_envs([("JWT_ALGO", "RS256"), ("JWT_PASSPHRASE", "secret-pass")])
        .with_config(|config, _| {
            let jwt = config.section_mut::<laravel_jwt_auth::JwtConfig>();
            jwt.private_key = Some(key("id_rsa_encrypted"));
            jwt.public_key = Some(key("id_rsa_encrypted.pub"));
        })
        .create();
    app.scope(async || round_trip(&app, "RS256").await).await
}

#[laravel::test]
async fn a_wrong_passphrase_fails() -> laravel::Result<()> {
    let app = common::configure()
        .with_envs([("JWT_ALGO", "RS256"), ("JWT_PASSPHRASE", "wrong")])
        .with_config(|config, _| {
            let jwt = config.section_mut::<laravel_jwt_auth::JwtConfig>();
            jwt.private_key = Some(key("id_rsa_encrypted"));
            jwt.public_key = Some(key("id_rsa_encrypted.pub"));
        })
        .create();
    app.scope(async || {
        create_user("taylor@laravel.com").await?;
        let response = app
            .post("/api/auth/login")
            .json(json!({ "email": "taylor@laravel.com", "password": "password" }))
            .await;
        response.assert_status(500);
        assert!(
            response.text().contains("It was not possible to parse your key"),
            "{}",
            response.text()
        );
        Ok(())
    })
    .await
}
