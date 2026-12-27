use std::{num::ParseIntError, str::FromStr, sync::LazyLock};

use anyhow::anyhow;
use base64::prelude::*;
use chacha20poly1305::{
    AeadInOut, XChaCha20Poly1305, XNonce,
    aead::{Generate, Key},
};
use hmac::KeyInit;
use regex::Regex;
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::error::{AppError, AppResult};

pub(crate) struct SealingKey(XChaCha20Poly1305);

impl SealingKey {
    /// Returns a cipher and the secret key.
    pub(crate) fn generate() -> (Self, SecretString) {
        let key = Key::<XChaCha20Poly1305>::generate();
        let key_string = hex::encode(key);
        (Self(XChaCha20Poly1305::new(&key)), key_string.into())
    }
}

impl FromStr for SealingKey {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let bytes = hex::decode(s)?;
        let arr: [u8; 32] = bytes.as_slice().try_into()?;
        let key = arr.into();
        Ok(Self(XChaCha20Poly1305::new(&key)))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Version {
    V1,
}

impl Version {
    const CURRENT: Self = Self::V1;
}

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
            || url.domain().is_none()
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

impl ForgejoToken {
    const MAX_LENGTH: usize = 256;
}

impl TryFrom<String> for ForgejoToken {
    type Error = &'static str;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        let value = value.trim();
        if value.is_empty()
            || value.len() > ForgejoToken::MAX_LENGTH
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

#[derive(Debug, Clone, Deserialize)]
#[serde(try_from = "String")]
struct WebhookSecret(SecretString);

impl WebhookSecret {
    const NUM_BYTES: usize = 32;

    fn generate() -> Self {
        let bytes: Vec<_> = rand::random_iter::<u8>().take(Self::NUM_BYTES).collect();
        let webhook_secret = hex::encode(bytes).into();
        Self(webhook_secret)
    }
}

impl TryFrom<String> for WebhookSecret {
    type Error = anyhow::Error;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        let value = value.trim();
        let bytes = hex::decode(value)?;
        if bytes.len() != Self::NUM_BYTES {
            return Err(anyhow!("webhook secret must be a 32 bytes hex string"));
        }
        Ok(Self(value.into()))
    }
}

impl Serialize for WebhookSecret {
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
    forgejo_repository: ForgejoRepo,
    forgejo_token: ForgejoToken,
}

#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct SealedPayload {
    version: Version,
    webhook_secret: WebhookSecret,
    #[serde(flatten)]
    pub(crate) target: SealedTarget,
}

impl SealedPayload {
    pub(crate) fn new(target: SealedTarget) -> Self {
        Self {
            version: Version::CURRENT,
            webhook_secret: WebhookSecret::generate(),
            target,
        }
    }

    pub(crate) fn webhook_secret(&self) -> &SecretString {
        &self.webhook_secret.0
    }

    const BUFFER_SIZE: usize = 4096;

    /// Seals self into a base64-encoded String
    ///
    /// All errors are internal.
    pub(crate) fn seal(self, key: &SealingKey) -> anyhow::Result<String> {
        let nonce = XNonce::generate();
        let mut output = Zeroizing::new(Vec::with_capacity(Self::BUFFER_SIZE));
        serde_json::to_writer(&mut *output, &self)?;
        key.0.encrypt_in_place(&nonce, b"", &mut *output)?;
        let sealed = BASE64_URL_SAFE_NO_PAD.encode([&nonce[..], &output[..]].concat());
        Ok(sealed)
    }

    /// Parses a base64-encoded String into self
    ///
    /// All errors will be returned as BadRequest.
    pub(crate) fn parse(sealed: String, keys: &[SealingKey]) -> anyhow::Result<Self> {
        let input = BASE64_URL_SAFE_NO_PAD.decode(sealed)?;
        const NONCE_LEN: usize = size_of::<XNonce>(); // 24
        let (nonce, ciphertext) = input
            .split_first_chunk::<NONCE_LEN>()
            .ok_or_else(|| anyhow!("input too short"))?;
        let nonce: XNonce = (*nonce).into();
        let mut buffer = Zeroizing::new(ciphertext.to_vec());
        for key in keys.iter().rev() {
            if key.0.decrypt_in_place(&nonce, b"", &mut *buffer).is_ok() {
                return Ok(serde_json::from_slice(&buffer)?);
            }
        }

        Err(anyhow!("failed to decrypt"))
    }
}

impl SealedTarget {
    pub(crate) fn verify(&self, github_repository_id: u64) -> AppResult<()> {
        // The only verification is making sure the github repo ID matches the requested one.
        if github_repository_id != self.github_repository_id.0 {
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
                &self.forgejo_repository.owner,
                &self.forgejo_repository.name,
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
                forgejo_repository: ForgejoRepo {
                    owner: "sunoru".to_owned(),
                    name: "ci-status-relay".to_owned(),
                },
                forgejo_token: ForgejoToken(MOCK_FORGEJO_TOKEN.to_owned().into()),
            }
        }

        pub(crate) fn mock_custom(key: &str, value: &str) -> serde_json::Result<Self> {
            let mut target_json =
                serde_json::to_value(SealedTarget::mock()).expect("can be serialized");
            target_json[key] = value.into();
            serde_json::from_value(target_json)
        }
    }

    #[test]
    fn serde_invalid() {
        for (key, value) in [
            ("forgejo_url", "https://127.0.0.1"),
            ("forgejo_url", "https://20070128"),
            ("forgejo_url", "https://[::1]"),
            ("forgejo_url", "http://codeberg.org"),
            ("forgejo_url", "https://codeberg.org/?query=123"),
            ("forgejo_repository", "../repo"),
            ("forgejo_repository", "no_owner"),
            ("forgejo_repository", "invalid~name"),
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
        let (id1, _) = SealingKey::generate();
        let (id2, _) = SealingKey::generate();
        let payload = SealedPayload::new(SealedTarget::mock());
        let original_secret = payload.webhook_secret().expose_secret().to_owned();
        let sealed = payload.seal(&id1).expect("sealed");

        let decrypted = SealedPayload::parse(sealed.clone(), std::slice::from_ref(&id1))
            .expect("decrypt for self");
        assert_eq!(decrypted.webhook_secret.0.expose_secret(), original_secret);
        assert_eq!(
            decrypted.target.forgejo_token.0.expose_secret(),
            MOCK_FORGEJO_TOKEN
        );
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
        let payload = SealedPayload::new(target);
        let secret = payload.webhook_secret.0.expose_secret();
        let log = format!("{payload:?}");
        assert!(!log.contains(MOCK_FORGEJO_TOKEN));
        assert!(!log.contains(secret));
    }
}
