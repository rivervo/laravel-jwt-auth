//! The `jwt:secret` command.

use laravel::console::{Console, command};

use crate::config;

/// Set the JWTAuth secret key used to sign the tokens
#[command("jwt:secret")]
pub async fn secret(
    /// Display the key instead of modifying files.
    #[arg(short, long)]
    show: bool,
    /// Skip generating key if it already exists.
    #[arg(long)]
    always_no: bool,
    /// Skip confirmation when overwriting an existing key.
    #[arg(short, long)]
    force: bool,
    console: &mut Console,
) -> laravel::Result<()> {
    let key = laravel::str::random(64);

    if show {
        console.line(&key);
        return Ok(());
    }

    let path = laravel::config().app.base_path.join(".env");

    if !path.exists() {
        display_key(console, &key);
        return Ok(());
    }

    let contents = std::fs::read_to_string(&path)?;

    if contents.contains("JWT_SECRET") {
        if always_no {
            console.line("Secret key already exists. Skipping...");
            return Ok(());
        }

        let confirmed = force
            || console
                .confirm("This will invalidate all existing tokens. Are you sure you want to override the secret key?")
                .default(false)
                .await?;
        if !confirmed {
            console.line("Phew... No changes were made to your secret key.");
            return Ok(());
        }

        // Replace the current value, as `str_replace('JWT_SECRET='.config('jwt.secret'), ...)` does...
        let current = config::current().secret.unwrap_or_default();
        let updated = contents.replace(&format!("JWT_SECRET={current}"), &format!("JWT_SECRET={key}"));
        std::fs::write(&path, updated)?;
    } else {
        let mut file = std::fs::OpenOptions::new().append(true).open(&path)?;
        std::io::Write::write_all(&mut file, format!("\nJWT_SECRET={key}\n").as_bytes())?;
    }

    display_key(console, &key);

    Ok(())
}

fn display_key(console: &mut Console, key: &str) {
    console.info(format!("jwt-auth secret [{key}] set successfully."));
}
