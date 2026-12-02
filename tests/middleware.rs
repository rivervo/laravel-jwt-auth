mod common;

use common::{claims, create_user, token_for};
use laravel::testing::prelude::*;

#[laravel::test(app = common::create)]
async fn authenticate_requires_a_token(app: Application) -> laravel::Result<()> {
    app.get("/api/jwt/me")
        .await
        .assert_status(401)
        .assert_header("www-authenticate", "jwt-auth")
        .assert_json_path("message", "Token not provided");

    app.get("/api/jwt/me")
        .token("foo")
        .await
        .assert_status(401)
        .assert_json_path("message", "Wrong number of segments");

    Ok(())
}

#[laravel::test(app = common::create)]
async fn authenticate_lets_valid_tokens_through(app: Application) -> laravel::Result<()> {
    create_user("taylor@laravel.com").await?;
    let token = token_for(&app, "taylor@laravel.com").await;

    app.get("/api/jwt/me")
        .token(&token)
        .await
        .assert_ok()
        .assert_see("taylor@laravel.com");

    Ok(())
}

#[laravel::test(app = common::create)]
async fn authenticate_rejects_tokens_of_missing_users(app: Application) -> laravel::Result<()> {
    let user = create_user("taylor@laravel.com").await?;
    let token = token_for(&app, "taylor@laravel.com").await;
    user.delete().await?;

    app.get("/api/jwt/me")
        .token(&token)
        .await
        .assert_status(401)
        .assert_json_path("message", "User not found");

    Ok(())
}

#[laravel::test(app = common::create)]
async fn check_lets_guests_through(app: Application) -> laravel::Result<()> {
    create_user("taylor@laravel.com").await?;
    let token = token_for(&app, "taylor@laravel.com").await;

    app.get("/api/jwt/check").await.assert_ok().assert_see("guest");
    app.get("/api/jwt/check")
        .token("foo")
        .await
        .assert_ok()
        .assert_see("guest");
    app.get("/api/jwt/check")
        .token(&token)
        .await
        .assert_ok()
        .assert_see("taylor@laravel.com");

    Ok(())
}

#[laravel::test(app = common::create)]
async fn refresh_token_sends_a_new_token(app: Application) -> laravel::Result<()> {
    create_user("taylor@laravel.com").await?;
    let token = token_for(&app, "taylor@laravel.com").await;

    app.get("/api/jwt/refresh")
        .await
        .assert_status(401)
        .assert_json_path("message", "Token not provided");

    let response = app.get("/api/jwt/refresh").token(&token).await;
    // The handler runs after the old token is blacklisted, so it sees a guest...
    response.assert_ok().assert_see("guest");
    let header = response.header("authorization").expect("an Authorization header");
    let refreshed = header.strip_prefix("Bearer ").expect("a bearer token");
    assert_eq!(claims(refreshed)["sub"], claims(&token)["sub"]);

    app.get("/api/jwt/refresh")
        .token(&token)
        .await
        .assert_status(401)
        .assert_json_path("message", "The token has been blacklisted");
    app.get("/api/jwt/me").token(refreshed).await.assert_ok();

    Ok(())
}

#[laravel::test(app = common::create)]
async fn authenticate_and_renew_sends_a_new_token(app: Application) -> laravel::Result<()> {
    create_user("taylor@laravel.com").await?;
    let token = token_for(&app, "taylor@laravel.com").await;

    let response = app.get("/api/jwt/renew").token(&token).await;
    response.assert_ok().assert_see("taylor@laravel.com");
    let refreshed = response
        .header("authorization")
        .and_then(|header| header.strip_prefix("Bearer "))
        .expect("a bearer token")
        .to_owned();

    app.get("/api/jwt/me").token(&token).await.assert_status(401);
    app.get("/api/jwt/me").token(&refreshed).await.assert_ok();

    Ok(())
}

#[laravel::test(app = common::create)]
async fn the_middleware_dont_authenticate_a_token_for_another_model(app: Application) -> laravel::Result<()> {
    create_user("taylor@laravel.com").await?;
    let team = common::create_team("Laravel").await?;
    let token = token_for(&app, "taylor@laravel.com").await;
    assert_eq!(claims(&token)["sub"], team.id.to_string());

    // The user's token names the user model in `prv`, so the team with the same ID isn't its user...
    app.get("/api/jwt/team")
        .token(&token)
        .await
        .assert_status(401)
        .assert_json_path("message", "User not found");
    app.get("/api/jwt/team/renew").token(&token).await.assert_status(401);
    app.get("/api/jwt/team/check")
        .token(&token)
        .await
        .assert_ok()
        .assert_see("guest");

    // ...while a token without `prv` still authenticates either model, as in jwt-auth.
    let unlocked = common::php_token(
        &serde_json::json!({
            "iss": "http://localhost/api/auth/login",
            "iat": laravel::now().timestamp().as_second(),
            "exp": laravel::now().timestamp().as_second() + 3600,
            "nbf": laravel::now().timestamp().as_second(),
            "jti": "Ab3dEf6hIj9kLm2n",
            "sub": team.id.to_string(),
        }),
        common::SECRET,
    );
    app.get("/api/jwt/team")
        .token(&unlocked)
        .await
        .assert_ok()
        .assert_see("Laravel");

    Ok(())
}
