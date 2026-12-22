use std::time::Duration;

const FETCH_TIMEOUT: Duration = Duration::from_secs(10);

pub(crate) fn reqwest_client() -> anyhow::Result<reqwest::Client> {
    Ok(reqwest::Client::builder().timeout(FETCH_TIMEOUT).build()?)
}
