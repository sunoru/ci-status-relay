use std::{
    fs::File,
    io::{BufRead, BufReader},
    path::Path,
};

use age::pq::{Identity, Recipient};
use anyhow::anyhow;

pub(crate) struct AppState {
    identities: Vec<Identity>,
    recipient: Recipient,
}

impl AppState {
    pub(crate) fn parse_file(keys_file: &Path) -> anyhow::Result<Self> {
        if !keys_file.exists() {
            todo!()
        }
        let file = File::open(keys_file)?;
        let mut identities = Vec::new();
        for line in BufReader::new(file).lines() {
            let line = line?;
            if line.trim_start().starts_with("#") {
                continue;
            }
            identities.push(line.parse::<Identity>().map_err(|err| anyhow!("{}", err))?);
        }
        let recipient = identities
            .iter()
            .last()
            .ok_or_else(|| anyhow!("No identity found in file"))?
            .to_public();
        Ok(Self {
            identities,
            recipient,
        })
    }

    #[expect(unused)]
    pub(crate) fn identities(&self) -> &Vec<Identity> {
        &self.identities
    }

    pub(crate) fn recipient(&self) -> &Recipient {
        &self.recipient
    }
}
