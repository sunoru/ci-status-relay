use std::{
    fs::File,
    io::{BufRead, BufReader},
    path::Path,
    time::Duration,
};

use anyhow::anyhow;
use reqwest::redirect;

use crate::{dns::PublicResolver, sealed::SealingKey};

// Needs to be smaller than 10 since that's Github's webhook timeout limit.
const FETCH_TIMEOUT: Duration = Duration::from_secs(7);

pub(crate) struct AppState {
    keys: Vec<SealingKey>,
    http_client: reqwest::Client,
}

impl AppState {
    pub(crate) fn new(keys: Vec<SealingKey>, http_client: reqwest::Client) -> anyhow::Result<Self> {
        if keys.is_empty() {
            return Err(anyhow!("No key found in keys file"));
        }
        Ok(Self { keys, http_client })
    }

    pub(crate) async fn init(keys_file: &Path) -> anyhow::Result<Self> {
        if !keys_file.exists() {
            return Err(anyhow!(
                "Keys file doesn't exist - please run `ci-status-relay keygen` first."
            ));
        }
        let file = File::open(keys_file)?;
        let mut keys = Vec::new();
        for line in BufReader::new(file).lines() {
            let line = line?;
            let line = line.trim_start();
            if line.starts_with("#") || line.is_empty() {
                continue;
            }
            keys.push(line.parse()?);
        }
        let http_client = reqwest::Client::builder()
            .timeout(FETCH_TIMEOUT)
            .redirect(redirect::Policy::none())
            .no_proxy()
            .dns_resolver(PublicResolver)
            .build()?;
        Self::new(keys, http_client)
    }

    pub(crate) fn keys(&self) -> &Vec<SealingKey> {
        &self.keys
    }

    pub(crate) fn latest_key(&self) -> &SealingKey {
        self.keys.last().expect("non empty")
    }

    pub(crate) fn http_client(&self) -> &reqwest::Client {
        &self.http_client
    }
}
