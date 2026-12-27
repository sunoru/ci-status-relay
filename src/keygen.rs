use std::{fs::File, io::Write, os::unix::fs::OpenOptionsExt, path::Path};

use crossterm::style::Stylize;
use inquire::Confirm;
use secrecy::ExposeSecret;

use crate::sealed::SealingKey;

pub(crate) fn keygen(keys_file: &Path) -> anyhow::Result<()> {
    let abort = move || {
        eprintln!("{} Aborted.", "✗".red().bold());
        std::process::exit(1);
    };
    eprintln!(
        "{} Generating a key in {}…",
        "·".blue().bold(),
        keys_file.to_string_lossy().blue()
    );
    if keys_file.exists() {
        let confirm =
            Confirm::new("File already exists. Continue? (a new key will be appended to it)")
                .with_default(false)
                .with_formatter(&|b| {
                    if b {
                        "Yes".to_owned()
                    } else {
                        "Cancelled".to_owned()
                    }
                })
                .prompt()?;
        if !confirm {
            abort();
        }
    }

    let (_, secret) = SealingKey::generate();
    let mut file = File::options()
        .append(true)
        .create(true)
        .mode(0o600)
        .open(keys_file)?;
    writeln!(
        &mut file,
        "# created: {}",
        jiff::ZonedDateTime::now().strftime("%Y-%m-%dT%H:%M:%S%:z")
    )?;
    writeln!(&mut file, "{}", secret.expose_secret())?;

    eprintln!("{} Done.", "✔".green().bold());

    Ok(())
}
