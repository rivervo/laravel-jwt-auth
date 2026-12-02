mod common;

use laravel::testing::prelude::*;

fn app_in(directory: &std::path::Path) -> Application {
    let directory = directory.to_path_buf();

    common::configure()
        .with_config(move |config, _| config.app.base_path = directory.clone())
        .create()
}

#[laravel::test]
async fn show_displays_a_key_without_writing() -> laravel::Result<()> {
    let directory = tempfile::tempdir()?;
    std::fs::write(directory.path().join(".env"), "APP_NAME=Laravel\n")?;
    let app = app_in(directory.path());

    app.scope(async || {
        let result = app.command("jwt:secret --show").await;
        result.assert_successful();
        assert_eq!(result.output().trim().len(), 64);
        assert_eq!(
            std::fs::read_to_string(directory.path().join(".env"))?,
            "APP_NAME=Laravel\n"
        );

        Ok(())
    })
    .await
}

#[laravel::test]
async fn the_secret_is_appended_to_the_env_file() -> laravel::Result<()> {
    let directory = tempfile::tempdir()?;
    std::fs::write(directory.path().join(".env"), "APP_NAME=Laravel\n")?;
    let app = app_in(directory.path());

    app.scope(async || {
        app.command("jwt:secret")
            .await
            .assert_successful()
            .assert_error_output_contains("set successfully.");

        let contents = std::fs::read_to_string(directory.path().join(".env"))?;
        let secret = contents
            .strip_prefix("APP_NAME=Laravel\n\nJWT_SECRET=")
            .and_then(|rest| rest.strip_suffix('\n'))
            .expect("an appended secret");
        assert_eq!(secret.len(), 64);
        assert!(secret.bytes().all(|byte| byte.is_ascii_alphanumeric()));

        Ok(())
    })
    .await
}

#[laravel::test]
async fn an_existing_secret_is_replaced_only_when_confirmed() -> laravel::Result<()> {
    let directory = tempfile::tempdir()?;
    let original = format!("JWT_SECRET={}\n", common::SECRET);
    std::fs::write(directory.path().join(".env"), &original)?;
    let app = app_in(directory.path());

    app.scope(async || {
        let path = directory.path().join(".env");

        app.command("jwt:secret --always-no")
            .await
            .assert_successful()
            .assert_output_contains("Secret key already exists. Skipping...");
        assert_eq!(std::fs::read_to_string(&path)?, original);

        app.command("jwt:secret")
            .expects_confirmation(
                "This will invalidate all existing tokens. Are you sure you want to override the secret key?",
                false,
            )
            .await
            .assert_successful()
            .assert_output_contains("Phew... No changes were made to your secret key.");
        assert_eq!(std::fs::read_to_string(&path)?, original);

        app.command("jwt:secret --force").await.assert_successful();
        let contents = std::fs::read_to_string(&path)?;
        assert_ne!(contents, original);
        assert!(contents.starts_with("JWT_SECRET="));
        assert_eq!(contents.trim_end().len(), "JWT_SECRET=".len() + 64);

        Ok(())
    })
    .await
}

#[laravel::test]
async fn without_an_env_file_the_key_is_only_displayed() -> laravel::Result<()> {
    let directory = tempfile::tempdir()?;
    let app = app_in(directory.path());

    app.scope(async || {
        app.command("jwt:secret")
            .await
            .assert_successful()
            .assert_error_output_contains("set successfully.");
        assert!(!directory.path().join(".env").exists());

        Ok(())
    })
    .await
}
