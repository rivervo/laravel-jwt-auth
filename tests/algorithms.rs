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
