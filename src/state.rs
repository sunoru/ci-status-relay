use std::{
    fs::File,
    io::{BufRead, BufReader},
    path::Path,
};

use age::pq::{Identity, Recipient};
use anyhow::anyhow;

use crate::github;

pub(crate) struct AppState {
    identities: Vec<Identity>,
    recipient: Recipient,
    github_oidc_verifier: github::OidcVerifier,
}

impl AppState {
    pub(crate) fn new(
        identities: Vec<Identity>,
        github_oidc_verifier: github::OidcVerifier,
    ) -> anyhow::Result<Self> {
        let recipient = identities
            .iter()
            .last()
            .ok_or_else(|| anyhow!("No identity found in file"))?
            .to_public();

        Ok(Self {
            identities,
            recipient,
            github_oidc_verifier,
        })
    }

    pub(crate) async fn init(keys_file: &Path) -> anyhow::Result<Self> {
        if !keys_file.exists() {
            return Err(anyhow!(
                "Keys file doesn't exist - please run `ci-status-relay keygen` first."
            ));
        }
        let file = File::open(keys_file)?;
        let mut identities = Vec::new();
        for line in BufReader::new(file).lines() {
            let line = line?;
            let line = line.trim_start();
            if line.starts_with("#") || line.is_empty() {
                continue;
            }
            identities.push(line.parse::<Identity>().map_err(|err| anyhow!("{}", err))?);
        }
        let github_oidc_verifier = github::OidcVerifier::from_github().await?;
        Self::new(identities, github_oidc_verifier)
    }

    pub(crate) fn identities(&self) -> &Vec<Identity> {
        &self.identities
    }

    pub(crate) fn recipient(&self) -> &Recipient {
        &self.recipient
    }

    pub(crate) fn github_oidc_verifier(&self) -> &github::OidcVerifier {
        &self.github_oidc_verifier
    }
}
