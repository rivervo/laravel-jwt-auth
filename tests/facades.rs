//! 0.2: the `JWTAuth` and `JWTFactory` facades, parser customization, custom claims, and the
//! payload's getters. Ported from jwt-auth's `JWTAuthTest`, `ParserTest`, `FactoryTest` and
//! `PayloadTest` where they map.

mod common;

use common::{claims, create_user, token_for};
use laravel::testing::prelude::*;
use laravel_jwt_auth::{CustomClaim, JwtAuth, JwtFactory, TokenParser};
use serde_json::json;

#[laravel::test(app = common::create)]
async fn the_factory_makes_payloads_without_a_user(_app: Application) -> laravel::Result<()> {
    let payload = JwtFactory::new("https://example.com")
        .custom_claims([("sub", json!("service")), ("role", json!("admin"))])
        .set_ttl(Some(10))
        .make()?;

    assert_eq!(payload.issuer(), Some(&json!("https://example.com")));
    assert_eq!(payload.subject(), Some(&json!("service")));
    assert_eq!(payload["role"], json!("admin"));
    assert_eq!(payload.expiration().unwrap() - payload.issued_at().unwrap(), 600);
    assert!(payload.not_before().is_some());
    assert!(payload.jwt_id().is_some());

    let token = JwtAuth::encode(&payload)?;
    let decoded = JwtAuth::with_issuer("x").set_token(&token)?.get_payload().await?;
    assert_eq!(decoded["role"], json!("admin"));
    Ok(())
}

#[laravel::test(app = common::create)]
async fn tokens_can_be_checked_refreshed_and_invalidated(app: Application) -> laravel::Result<()> {
    create_user("taylor@laravel.com").await?;
    let token = token_for(&app, "taylor@laravel.com").await;

    let auth = JwtAuth::with_issuer("x").set_token(&token)?;
    assert!(auth.check().await);
    assert!(auth.check_subject_model::<common::User>().await?);

    let refreshed = auth.refresh(false, false).await?;
    assert_ne!(refreshed, token);
    assert!(
        !JwtAuth::with_issuer("x").set_token(&token)?.check().await,
        "the old token is blacklisted"
    );

    let fresh = JwtAuth::with_issuer("x").set_token(&refreshed)?;
    fresh.invalidate(false).await?;
    assert!(!fresh.check().await);
    Ok(())
}

#[laravel::test(app = common::create)]
async fn tokens_can_be_made_for_a_user_with_extra_claims(_app: Application) -> laravel::Result<()> {
    let user = create_user("taylor@laravel.com").await?;

    let token = JwtAuth::with_issuer("https://example.com")
        .claims([("role", "admin")])
        .from_user(&user)?;

    let claims = claims(&token);
    assert_eq!(claims["role"], json!("admin"));
    assert_eq!(claims["sub"], json!(user.id.to_string()));
    assert_eq!(claims["iss"], json!("https://example.com"));
    Ok(())
}

#[laravel::test(app = common::create)]
async fn set_token_rejects_malformed_tokens(_app: Application) {
    let error = JwtAuth::with_issuer("x").set_token("not-a-token").unwrap_err();
    assert_eq!(error.to_string(), "Wrong number of segments");
}

fn custom_parsers() -> Application {
    common::with_config(|config| {
        config
            .parser
            .set_key("access_token")
            .set_header_name("x-auth")
            .set_header_prefix("JWT");
        config.parser.add_parser(TokenParser::custom(|request| {
            request.header("x-custom-token").map(str::to_owned)
        }));
    })
}

#[laravel::test(app = custom_parsers)]
async fn the_parser_chain_can_be_customized(app: Application) -> laravel::Result<()> {
    create_user("taylor@laravel.com").await?;
    let token = token_for(&app, "taylor@laravel.com").await;

    app.get("/api/check")
        .header("x-auth", format!("JWT {token}"))
        .await
        .assert_see("taylor@laravel.com");
    app.get(format!("/api/check?access_token={token}"))
        .await
        .assert_see("taylor@laravel.com");
    app.get(format!("/api/check?token={token}")).await.assert_see("guest");
    app.get("/api/check").token(&token).await.assert_see("guest");
    app.get("/api/check")
        .header("x-custom-token", token.as_str())
        .await
        .assert_see("taylor@laravel.com");
    Ok(())
}

fn only_query_string() -> Application {
    common::with_config(|config| {
        config.parser.set_chain(vec![TokenParser::QueryString]);
    })
}

#[laravel::test(app = only_query_string)]
async fn the_chain_can_be_replaced(app: Application) -> laravel::Result<()> {
    create_user("taylor@laravel.com").await?;
    let token = token_for(&app, "taylor@laravel.com").await;

    app.get("/api/check").token(&token).await.assert_see("guest");
    app.get(format!("/api/check?token={token}"))
        .await
        .assert_see("taylor@laravel.com");
    Ok(())
}

fn only_input_source() -> Application {
    common::with_config(|config| {
        config.parser.set_chain(vec![TokenParser::InputSource]);
    })
}

/// `InputSource` reads `$request->input('token')`, which includes the query string, so a `GET`
/// request with `?token=` authenticates even without the `QueryString` parser.
#[laravel::test(app = only_input_source)]
async fn the_input_source_reads_the_query_string(app: Application) -> laravel::Result<()> {
    create_user("taylor@laravel.com").await?;
    let token = token_for(&app, "taylor@laravel.com").await;

    app.get(format!("/api/check?token={token}"))
        .await
        .assert_see("taylor@laravel.com");
    app.get("/api/check").token(&token).await.assert_see("guest");
    app.get("/api/check?token=").await.assert_see("guest");
    Ok(())
}

fn with_custom_claim() -> Application {
    common::with_config(|config| {
        config.custom_claims.push(CustomClaim::new("tenant", |value| {
            if value == "acme" {
                Ok(())
            } else {
                Err("Invalid value provided for claim [tenant]".to_owned())
            }
        }));
    })
}

#[laravel::test(app = with_custom_claim)]
async fn custom_claims_are_validated(_app: Application) -> laravel::Result<()> {
    let good = JwtFactory::new("x")
        .custom_claims([("sub", "1"), ("tenant", "acme")])
        .make()?;
    let token = JwtAuth::encode(&good)?;
    assert!(JwtAuth::with_issuer("x").set_token(&token)?.check().await);

    let error = JwtFactory::new("x")
        .custom_claims([("sub", "1"), ("tenant", "other")])
        .make()
        .unwrap_err();
    assert_eq!(error.to_string(), "Invalid value provided for claim [tenant]");
    Ok(())
}

fn without_jti() -> Application {
    common::with_config(|config| {
        config.default_claims = ["iss", "iat", "exp", "nbf"].map(str::to_owned).to_vec();
        config.required_claims = ["iss", "iat", "exp", "nbf", "sub"].map(str::to_owned).to_vec();
    })
}

#[laravel::test(app = without_jti)]
async fn the_default_claims_can_be_changed(_app: Application) -> laravel::Result<()> {
    let payload = JwtFactory::new("x").custom_claims([("sub", "1")]).make()?;
    assert!(payload.jwt_id().is_none());
    Ok(())
}
