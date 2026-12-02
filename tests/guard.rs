mod common;

use common::{SECRET, claims, create_team, create_user, php_token, token_for};
use laravel::testing::prelude::*;
use laravel::time::ToSpan;
use serde_json::json;

#[laravel::test(app = common::create)]
async fn login_returns_a_token_with_the_php_claims(app: Application) -> laravel::Result<()> {
    let user = create_user("taylor@laravel.com").await?;
    let now = laravel::now().timestamp().as_second();

    let response = app
        .post("/api/auth/login")
        .json(json!({ "email": "taylor@laravel.com", "password": "password" }))
        .await;
    response
        .assert_ok()
        .assert_json_path("token_type", "bearer")
        .assert_json_path("expires_in", 3600);

    let token = response.json()["access_token"].as_str().unwrap().to_owned();
    let header = claims(&format!("x.{}", token.split('.').next().unwrap()));
    assert_eq!(header, json!({ "typ": "JWT", "alg": "HS256" }));

    let claims = claims(&token);
    assert_eq!(claims["iss"], "http://localhost/api/auth/login");
    assert_eq!(claims["sub"], user.id.to_string());
    assert_eq!(claims["prv"], "23bd5c8949f600adb39e701c400872db7a5976f7");
    assert_eq!(claims["email"], "taylor@laravel.com");
    assert_eq!(claims["jti"].as_str().unwrap().len(), 16);
    let iat = claims["iat"].as_i64().unwrap();
    assert!((now - 1..=now + 1).contains(&iat));
    assert_eq!(claims["nbf"].as_i64(), Some(iat));
    assert_eq!(claims["exp"].as_i64(), Some(iat + 3600));

    Ok(())
}

#[laravel::test(app = common::create)]
async fn login_fails_with_wrong_credentials(app: Application) -> laravel::Result<()> {
    create_user("taylor@laravel.com").await?;

    app.post("/api/auth/login")
        .json(json!({ "email": "taylor@laravel.com", "password": "wrong" }))
        .await
        .assert_status(401)
        .assert_json_path("error", "Unauthorized");

    app.post("/api/auth/login")
        .json(json!({ "email": "nobody@laravel.com", "password": "password" }))
        .await
        .assert_status(401);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn the_guard_authenticates_tokens_from_every_parser(app: Application) -> laravel::Result<()> {
    create_user("taylor@laravel.com").await?;
    let token = token_for(&app, "taylor@laravel.com").await;

    app.get("/api/auth/me")
        .token(&token)
        .await
        .assert_ok()
        .assert_see("taylor@laravel.com");
    app.get("/api/check").await.assert_see("guest");
    app.get("/api/check")
        .token(&token)
        .await
        .assert_see("taylor@laravel.com");
    app.get(format!("/api/check?token={token}"))
        .await
        .assert_see("taylor@laravel.com");
    app.get("/api/check")
        .cookie("token", &token)
        .await
        .assert_see("taylor@laravel.com");
    app.get(format!("/api/route/{token}"))
        .await
        .assert_see("taylor@laravel.com");
    app.post("/api/body")
        .json(json!({ "token": token }))
        .await
        .assert_see("taylor@laravel.com");
    app.get("/api/check")
        .header("authorization", format!("Basic abc, Bearer {token}"))
        .await
        .assert_see("taylor@laravel.com");

    Ok(())
}

#[laravel::test(app = common::create)]
async fn the_guard_rejects_invalid_tokens(app: Application) -> laravel::Result<()> {
    create_user("taylor@laravel.com").await?;
    let token = token_for(&app, "taylor@laravel.com").await;

    app.get("/api/auth/me").await.assert_status(401);
    app.get("/api/auth/me").token("foo.bar").await.assert_status(401);
    app.get("/api/auth/me")
        .token(format!("{token}x"))
        .await
        .assert_status(401);
    app.get("/api/auth/me")
        .token(php_token(&claims(&token), "another-secret-of-at-least-256-bits-long!!"))
        .await
        .assert_status(401);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn tokens_issued_by_php_are_accepted(app: Application) -> laravel::Result<()> {
    let user = create_user("taylor@laravel.com").await?;
    let now = laravel::now().timestamp().as_second();

    // The claims and their order as lcobucci/jwt writes them for `auth()->login($user)`...
    let token = php_token(
        &json!({
            "iss": "http://localhost/api/auth/login",
            "iat": now,
            "exp": now + 3600,
            "nbf": now,
            "jti": "Ab3dEf6hIj9kLm2n",
            "sub": user.id.to_string(),
            "prv": "23bd5c8949f600adb39e701c400872db7a5976f7",
        }),
        SECRET,
    );

    app.get("/api/auth/me")
        .token(&token)
        .await
        .assert_ok()
        .assert_see("taylor@laravel.com");
    app.get("/api/auth/payload")
        .token(&token)
        .await
        .assert_ok()
        .assert_json_path("jti", "Ab3dEf6hIj9kLm2n")
        .assert_json_path("sub", user.id.to_string());

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_token_for_another_model_doesnt_authenticate(app: Application) -> laravel::Result<()> {
    create_user("taylor@laravel.com").await?;
    let team = create_team("Laravel").await?;
    let token = token_for(&app, "taylor@laravel.com").await;
    assert_eq!(claims(&token)["sub"], team.id.to_string());

    // The user's token names the user model in `prv`, so it can't authenticate the team...
    app.get("/api/team").token(&token).await.assert_status(401);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn expired_tokens_are_rejected(app: Application) -> laravel::Result<()> {
    create_user("taylor@laravel.com").await?;
    let token = token_for(&app, "taylor@laravel.com").await;

    app.travel(61.minutes());

    app.get("/api/auth/me").token(&token).await.assert_status(401);
    app.get("/api/jwt/me")
        .token(&token)
        .await
        .assert_status(401)
        .assert_header("www-authenticate", "jwt-auth")
        .assert_json_path("message", "Token has expired");

    Ok(())
}

#[laravel::test]
async fn the_leeway_allows_for_clock_skew() -> laravel::Result<()> {
    let app = common::with_config(|config| config.leeway = 120);

    app.scope(async || {
        create_user("taylor@laravel.com").await?;
        let token = token_for(&app, "taylor@laravel.com").await;

        app.travel(61.minutes());
        app.get("/api/auth/me").token(&token).await.assert_ok();

        app.travel(2.minutes());
        app.get("/api/auth/me").token(&token).await.assert_status(401);

        Ok(())
    })
    .await
}

#[laravel::test(app = common::create)]
async fn logout_blacklists_the_token(app: Application) -> laravel::Result<()> {
    create_user("taylor@laravel.com").await?;
    let token = token_for(&app, "taylor@laravel.com").await;

    app.post("/api/auth/logout")
        .token(&token)
        .await
        .assert_ok()
        .assert_see("Successfully logged out");

    app.get("/api/auth/me").token(&token).await.assert_status(401);
    app.get("/api/jwt/me")
        .token(&token)
        .await
        .assert_status(401)
        .assert_json_path("message", "The token has been blacklisted");

    Ok(())
}

#[laravel::test(app = common::create)]
async fn refresh_issues_a_new_token_and_blacklists_the_old_one(app: Application) -> laravel::Result<()> {
    create_user("taylor@laravel.com").await?;
    let token = token_for(&app, "taylor@laravel.com").await;

    app.travel(10.minutes());

    let response = app.post("/api/auth/refresh").token(&token).await;
    response.assert_ok();
    let refreshed = response.text();

    let (old, new) = (claims(&token), claims(&refreshed));
    assert_ne!(old["jti"], new["jti"]);
    assert_eq!(old["iat"], new["iat"]);
    assert_eq!(new["sub"], old["sub"]);
    assert_eq!(new["prv"], old["prv"]);
    assert_eq!(new["email"], old["email"]);
    assert_eq!(new["exp"].as_i64().unwrap(), new["nbf"].as_i64().unwrap() + 3600);

    app.get("/api/auth/me").token(&token).await.assert_status(401);
    app.get("/api/auth/me").token(&refreshed).await.assert_ok();

    Ok(())
}

#[laravel::test(app = common::create)]
async fn expired_tokens_can_be_refreshed_within_the_refresh_ttl(app: Application) -> laravel::Result<()> {
    create_user("taylor@laravel.com").await?;
    let token = token_for(&app, "taylor@laravel.com").await;

    app.travel(2.hours());
    let response = app.post("/api/auth/refresh").token(&token).await;
    response.assert_ok();
    let refreshed = response.text();

    // Two weeks after the first login, the refreshed token keeps the first `iat`...
    app.travel(20_160.minutes());
    app.post("/api/auth/refresh")
        .token(&refreshed)
        .await
        .assert_status(500)
        .assert_see("Token has expired and can no longer be refreshed");

    Ok(())
}

#[laravel::test]
async fn the_grace_period_keeps_blacklisted_tokens_working() -> laravel::Result<()> {
    let app = common::with_config(|config| config.blacklist_grace_period = 30);

    app.scope(async || {
        create_user("taylor@laravel.com").await?;
        let token = token_for(&app, "taylor@laravel.com").await;

        app.post("/api/auth/refresh").token(&token).await.assert_ok();
        app.get("/api/auth/me").token(&token).await.assert_ok();

        app.travel(31.seconds());
        app.get("/api/auth/me").token(&token).await.assert_status(401);

        Ok(())
    })
    .await
}

#[laravel::test]
async fn logout_needs_the_blacklist() -> laravel::Result<()> {
    let app = common::with_config(|config| config.blacklist_enabled = false);

    app.scope(async || {
        create_user("taylor@laravel.com").await?;
        let token = token_for(&app, "taylor@laravel.com").await;

        app.post("/api/auth/logout")
            .token(&token)
            .await
            .assert_status(500)
            .assert_see("You must have the blacklist enabled to invalidate a token.");

        // Without the blacklist, refreshing leaves the old token working...
        app.post("/api/auth/refresh").token(&token).await.assert_ok();
        app.get("/api/auth/me").token(&token).await.assert_ok();

        Ok(())
    })
    .await
}

#[laravel::test]
async fn tokens_without_a_ttl_have_no_exp_claim() -> laravel::Result<()> {
    let app = common::with_config(|config| {
        config.ttl = None;
        config.required_claims.retain(|claim| claim != "exp");
    });

    app.scope(async || {
        create_user("taylor@laravel.com").await?;
        let token = token_for(&app, "taylor@laravel.com").await;
        assert!(claims(&token).get("exp").is_none());

        app.travel(1000.days());
        app.get("/api/auth/me").token(&token).await.assert_ok();

        Ok(())
    })
    .await
}

#[laravel::test]
async fn tokens_without_lock_subject_have_no_prv_claim() -> laravel::Result<()> {
    let app = common::with_config(|config| config.lock_subject = false);

    app.scope(async || {
        create_user("taylor@laravel.com").await?;
        let token = token_for(&app, "taylor@laravel.com").await;
        assert!(claims(&token).get("prv").is_none());

        app.get("/api/auth/me").token(&token).await.assert_ok();

        Ok(())
    })
    .await
}

#[laravel::test]
async fn a_short_secret_fails_as_lcobucci_does() -> laravel::Result<()> {
    let app = common::configure().with_envs([("JWT_SECRET", "short")]).create();

    app.scope(async || {
        create_user("taylor@laravel.com").await?;

        app.post("/api/auth/login")
            .json(json!({ "email": "taylor@laravel.com", "password": "password" }))
            .await
            .assert_status(500)
            .assert_see("Could not create token: Key provided is shorter than 256 bits, only 40 bits provided");

        Ok(())
    })
    .await
}

#[laravel::test(app = common::create)]
async fn refreshing_with_reset_claims_keeps_the_subject_lock(app: Application) -> laravel::Result<()> {
    create_user("taylor@laravel.com").await?;
    create_team("Laravel").await?;
    let token = token_for(&app, "taylor@laravel.com").await;

    let response = app.post("/api/auth/refresh/reset").token(&token).await;
    response.assert_ok();
    let refreshed = response.text();

    assert_eq!(claims(&refreshed)["prv"], claims(&token)["prv"]);
    assert!(claims(&refreshed).get("email").is_none());
    app.get("/api/auth/me").token(&refreshed).await.assert_ok();
    app.get("/api/team").token(&refreshed).await.assert_status(401);

    Ok(())
}

#[laravel::test]
async fn failed_logins_take_as_long_without_an_account() -> laravel::Result<()> {
    let app = common::configure()
        .with_config(|config, _| config.hashing.rounds = 10)
        .create();

    app.scope(async || {
        create_user("taylor@laravel.com").await?;
        let attempt = async |email: &str| {
            let started = std::time::Instant::now();
            app.post("/api/auth/login")
                .json(json!({ "email": email, "password": "wrong-password" }))
                .await
                .assert_status(401);
            started.elapsed()
        };

        attempt("taylor@laravel.com").await;
        let wrong_password = attempt("taylor@laravel.com").await;
        let missing_account = attempt("nobody@laravel.com").await;

        assert!(
            missing_account * 2 >= wrong_password,
            "a missing account took {missing_account:?}, a wrong password {wrong_password:?}"
        );

        Ok(())
    })
    .await
}
