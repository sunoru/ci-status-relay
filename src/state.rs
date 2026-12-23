use std::{
    fs::File,
    io::{BufRead, BufReader},
    path::Path,
    time::Duration,
};

use age::pq::{Identity, Recipient};
use anyhow::anyhow;
use reqwest::redirect;

use crate::{dns::PublicResolver, github};

const FETCH_TIMEOUT: Duration = Duration::from_secs(10);

pub(crate) struct AppState {
    identities: Vec<Identity>,
    recipient: Recipient,
    http_client: reqwest::Client,
    github_oidc_verifier: github::OidcVerifier,
}

impl AppState {
    pub(crate) fn new(
        identities: Vec<Identity>,
        http_client: reqwest::Client,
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
            http_client,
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
        let http_client = reqwest::Client::builder()
            .timeout(FETCH_TIMEOUT)
            .redirect(redirect::Policy::none())
            .no_proxy()
            .dns_resolver(PublicResolver)
            .build()?;
        let github_oidc_verifier = github::OidcVerifier::from_github(&http_client).await?;
        Self::new(identities, http_client, github_oidc_verifier)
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

    pub(crate) fn http_client(&self) -> &reqwest::Client {
        &self.http_client
    }
}
