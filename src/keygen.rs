use std::{
    fs::File,
    io::{IsTerminal, Write},
    os::unix::fs::OpenOptionsExt,
    path::Path,
};

use crossterm::style::Stylize;
use inquire::Confirm;
use secrecy::ExposeSecret;

pub(crate) fn keygen(keys_file: &Path) -> anyhow::Result<()> {
    let abort = move || {
        eprintln!("{} Aborted.", "✗".red().bold());
        std::process::exit(1);
    };
    eprintln!(
        "{} Generating a key pair in {}…",
        "·".blue().bold(),
        keys_file.to_string_lossy().blue()
    );
    if keys_file.exists() {
        let confirm =
            Confirm::new("File already exists. Continue? (a new key pair will be appended to it)")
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

    let identity = age::pq::Identity::generate();
    let recipient = identity.to_public();
    let secret = identity.to_string();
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
    writeln!(&mut file, "# public key: {}", recipient)?;
    writeln!(&mut file, "{}", secret.expose_secret())?;

    if std::io::stdout().is_terminal() {
        print!("Public key: ")
    }
    println!("{}", recipient);
    eprintln!("{} Done.", "✔".green().bold());

    Ok(())
}
