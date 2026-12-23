// I couldn't find any pre-LLM libraries that provide a mature SSRF guard, so let's implement a
// basic one ourselves.

use std::net::IpAddr;

use ip_network::IpNetwork;

/// Makes sure nothing is accessing local network addresses.
pub(crate) struct PublicResolver;

fn is_public(ip: IpAddr) -> bool {
    let ip = ip.to_canonical();
    IpNetwork::from(ip).is_global() && !ip.is_multicast()
}

impl reqwest::dns::Resolve for PublicResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        Box::pin(async move {
            let addrs: Vec<_> = tokio::net::lookup_host((name.as_str(), 0))
                .await?
                .filter(|addr| is_public(addr.ip()))
                .collect();
            if addrs.is_empty() {
                return Err(format!("{} has no public address", name.as_str()).into());
            }
            Ok(Box::new(addrs.into_iter()) as reqwest::dns::Addrs)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn ip_is_public() {
        for ip in ["1.1.1.1", "2606:4700::1111"] {
            assert!(
                is_public(ip.parse().expect("valid IP")),
                "{ip} should be public"
            )
        }
        for ip in [
            "127.0.0.1",
            "100.64.0.1",
            "::1",
            "::ffff:127.0.0.1",
            "224.0.0.1",
        ] {
            assert!(
                !is_public(ip.parse().expect("valid IP")),
                "{ip} should be private"
            )
        }
    }
}
