use std::{num::ParseIntError, sync::LazyLock};

use age::pq::{Identity, Recipient};
use base64::prelude::*;
use regex::Regex;
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};

use crate::error::{AppError, AppResult};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Version {
    V1,
}

const CURRENT_VERSION: Version = Version::V1;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
struct GithubRepoId(u64);

impl TryFrom<String> for GithubRepoId {
    type Error = ParseIntError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        let v = value.parse()?;
        Ok(Self(v))
    }
}

impl From<GithubRepoId> for String {
    fn from(value: GithubRepoId) -> Self {
        value.0.to_string()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
struct ForgejoUrl(url::Url);

impl TryFrom<String> for ForgejoUrl {
    type Error = String;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        let url: url::Url = value.parse().map_err(|e: url::ParseError| e.to_string())?;
        if url.scheme() != "https"
            || url.host().is_none()
            || !url.username().is_empty()
            || url.password().is_some()
            || url.query().is_some()
            || url.fragment().is_some()
        {
            return Err("should be a https URL to a forgejo instance".to_owned());
        }
        Ok(Self(url))
    }
}

impl From<ForgejoUrl> for String {
    fn from(value: ForgejoUrl) -> Self {
        value.0.to_string()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
struct ForgejoRepo {
    owner: String,
    name: String,
}

fn check_repo(owner: &str, name: &str) -> bool {
    static RE: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"^[A-Za-z0-9_\.-]+$").expect("valid regex"));
    for x in [owner, name] {
        if x == "." || x == ".." || !RE.is_match(x) {
            return false;
        }
    }
    true
}

impl TryFrom<String> for ForgejoRepo {
    type Error = &'static str;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        let Some((owner, name)) = value.split_once('/') else {
            return Err("should have a `/`");
        };
        if !check_repo(owner, name) {
            return Err("invalid owner or repo name");
        }
        Ok(Self {
            owner: owner.to_owned(),
            name: name.to_owned(),
        })
    }
}

impl std::fmt::Display for ForgejoRepo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.owner, self.name)
    }
}

impl From<ForgejoRepo> for String {
    fn from(value: ForgejoRepo) -> Self {
        value.to_string()
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(try_from = "String")]
struct ForgejoToken(SecretString);

const TOKEN_MAX_LEN: usize = 256;

impl TryFrom<String> for ForgejoToken {
    type Error = &'static str;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        let value = value.trim();
        if value.is_empty()
            || value.len() > TOKEN_MAX_LEN
            || !value.chars().all(|c| c.is_ascii_graphic())
        {
            return Err("invalid token");
        }
        Ok(Self(value.into()))
    }
}

impl Serialize for ForgejoToken {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        self.0.expose_secret().serialize(serializer)
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct SealedTarget {
    github_repository_id: GithubRepoId,
    forgejo_url: ForgejoUrl,
    forgejo_repo: ForgejoRepo,
    forgejo_token: ForgejoToken,
}

#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct SealedPayload {
    version: Version,
    #[serde(flatten)]
    pub(crate) target: SealedTarget,
}

impl SealedPayload {
    pub(crate) fn new(target: SealedTarget) -> Self {
        Self {
            version: CURRENT_VERSION,
            target,
        }
    }

    /// Seals self into a base64-encoded String
    ///
    /// All errors are internal.
    pub(crate) fn seal(self, recipient: &Recipient) -> anyhow::Result<String> {
        let encryptor =
            age::Encryptor::with_recipients(std::iter::once(recipient as &dyn age::Recipient))?;
        let mut output = Vec::new();
        let mut writer = encryptor.wrap_output(&mut output)?;
        serde_json::to_writer(&mut writer, &self)?;
        writer.finish()?;
        let sealed = BASE64_STANDARD.encode(output);
        Ok(sealed)
    }

    /// Parses a base64-encoded String into self
    ///
    /// All errors will be returned as BadRequest.
    pub(crate) fn parse(sealed: String, identities: &[Identity]) -> anyhow::Result<Self> {
        let input = BASE64_STANDARD.decode(sealed)?;
        let decryptor = age::Decryptor::new(&input[..])?;
        let reader = decryptor.decrypt(identities.iter().map(|id| id as &dyn age::Identity))?;
        Ok(serde_json::from_reader(reader)?)
    }
}

impl SealedTarget {
    pub(crate) fn verify(&self, github_repository_id: &str) -> AppResult<()> {
        // The only verification is making sure the github repo ID matches the requested one.
        if github_repository_id.parse() != Ok(self.github_repository_id.0) {
            return Err(AppError::BadRequest("invalid repository ID".to_owned()));
        }
        Ok(())
    }

    pub(crate) fn forgejo_status_api(&self, commit_sha: &str) -> String {
        let mut url = self.forgejo_url.0.clone();
        url.path_segments_mut()
            .expect("valid URL")
            .pop_if_empty()
            .extend([
                "api",
                "v1",
                "repos",
                &self.forgejo_repo.owner,
                &self.forgejo_repo.name,
                "statuses",
                commit_sha,
            ]);
        url.to_string()
    }

    pub(crate) fn forgejo_token(&self) -> &str {
        self.forgejo_token.0.expose_secret()
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) const MOCK_REPO_ID: u64 = 1495868023;
    pub(crate) const MOCK_FORGEJO_TOKEN: &str = "some_mock_forgejo_token";

    impl SealedTarget {
        fn mock() -> Self {
            Self {
                github_repository_id: GithubRepoId(MOCK_REPO_ID),
                forgejo_url: ForgejoUrl(
                    url::Url::parse("https://codeberg.org/").expect("valid url"),
                ),
                forgejo_repo: ForgejoRepo {
                    owner: "sunoru".to_owned(),
                    name: "ci-status-relay".to_owned(),
                },
                forgejo_token: ForgejoToken(MOCK_FORGEJO_TOKEN.to_owned().into()),
            }
        }

        pub(crate) fn mock_custom(key: &str, value: &str) -> serde_json::Result<Self> {
            let mut target_json =
                serde_json::to_value(SealedTarget::mock()).expect("can be serialized");
            let v = target_json
                .as_object_mut()
                .expect("is an object")
                .get_mut(key)
                .expect("key exists");
            *v = serde_json::to_value(value).expect("serializable");
            serde_json::from_value(target_json)
        }
    }

    #[test]
    fn serde_invalid() {
        for (key, value) in [
            ("forgejo_url", "http://codeberg.org"),
            ("forgejo_url", "https://codeberg.org/?query=123"),
            ("forgejo_repo", "../repo"),
            ("forgejo_repo", "no_owner"),
            ("forgejo_repo", "invalid~name"),
            ("forgejo_token", ""),
            ("forgejo_token", "invalid\ntoken"),
        ] {
            assert!(
                SealedTarget::mock_custom(key, value).is_err(),
                "{key} = {value:?} should be invalid"
            );
        }
    }

    #[test]
    fn seal_parse() {
        let id1 = Identity::generate();
        let id2 = Identity::generate();
        let re1 = id1.to_public();
        let payload = SealedPayload::new(SealedTarget::mock());
        let sealed = payload.seal(&re1).expect("sealed");

        let decrypted = SealedPayload::parse(sealed.clone(), std::slice::from_ref(&id1))
            .expect("decrypt for self");
        assert!(decrypted.target.forgejo_token.0.expose_secret() == MOCK_FORGEJO_TOKEN);
        assert!(
            SealedPayload::parse(sealed.clone(), std::slice::from_ref(&id2)).is_err(),
            "no identity"
        );
        assert!(
            SealedPayload::parse(sealed.clone(), &[id1, id2]).is_ok(),
            "old identity"
        );
    }

    #[test]
    fn verify() {
        let target = SealedTarget::mock();
        assert!(target.verify(&MOCK_REPO_ID.to_string()).is_ok(), "match");
        assert!(target.verify("123").is_err(), "not match");
        assert!(target.verify("").is_err(), "empty");
        assert!(target.verify("abc").is_err(), "not int");
    }

    #[test]
    fn forgejo_api_url() {
        let target = SealedTarget::mock();
        assert_eq!(
            target.forgejo_status_api("sha123"),
            "https://codeberg.org/api/v1/repos/sunoru/ci-status-relay/statuses/sha123"
        );

        let target = SealedTarget {
            forgejo_url: ForgejoUrl(url::Url::parse("https://a.com/forge/").expect("valid url")),
            ..SealedTarget::mock()
        };
        assert_eq!(
            target.forgejo_status_api("sha123"),
            "https://a.com/forge/api/v1/repos/sunoru/ci-status-relay/statuses/sha123"
        );
    }

    #[test]
    fn token_not_printed() {
        let target = SealedTarget::mock();
        let log = format!("{target:?}");
        assert!(!log.contains(MOCK_FORGEJO_TOKEN))
    }
}
