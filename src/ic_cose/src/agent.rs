use ic_agent::{agent::AgentConfig, export::reqwest::Url, Agent, Identity};
use ic_cose_types::format_error;
use std::sync::Arc;

pub(crate) fn agent_config(
    host: &str,
    identity: Arc<dyn Identity>,
    dynamic_routing: bool,
) -> Result<AgentConfig, String> {
    let mut url = Url::parse(host).map_err(|err| format!("invalid replica URL: {err}"))?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err("replica URL must use HTTP or HTTPS".into());
    }
    // ic-agent joins relative API paths against this gateway directory.
    if !url.path().ends_with('/') {
        url.set_path(&format!("{}/", url.path()));
    }
    let mut config = AgentConfig::default();
    // ic-agent's dynamic router requires a bare HTTPS domain. Use the supplied
    // endpoint directly for gateways with a path, IP address or custom port.
    config.background_dynamic_routing = dynamic_routing
        && url
            .domain()
            .is_some_and(|domain| url.as_str() == format!("https://{domain}/"));
    config.url = Some(url);
    config.identity = identity;
    Ok(config)
}

/// Builds an agent with query signature verification and the pinned IC root key.
/// Use [`build_local_agent`] explicitly for a local replica. Query signatures
/// authenticate a replica's reply; use update calls when consensus is required.
pub async fn build_agent(host: &str, identity: Arc<dyn Identity>) -> Result<Agent, String> {
    Agent::new(agent_config(host, identity, true)?).map_err(format_error)
}

/// Builds an agent for a trusted local replica, fetching its development root key.
/// Do not use this helper for mainnet or an untrusted endpoint.
pub async fn build_local_agent(host: &str, identity: Arc<dyn Identity>) -> Result<Agent, String> {
    let agent = Agent::new(agent_config(host, identity, false)?).map_err(format_error)?;
    agent.fetch_root_key().await.map_err(format_error)?;
    Ok(agent)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ic_agent::identity::AnonymousIdentity;

    #[tokio::test]
    async fn build_agent_accepts_https_without_fetching_root_key() {
        let agent = build_agent("https://ic0.app", Arc::new(AnonymousIdentity))
            .await
            .unwrap();
        assert!(format!("{agent:?}").contains("Agent"));
    }

    #[tokio::test]
    async fn custom_gateways_and_invalid_urls_do_not_panic() {
        for host in ["https://127.0.0.1", "https://example.org:8443/api/"] {
            assert!(build_agent(host, Arc::new(AnonymousIdentity)).await.is_ok());
        }
        for host in ["missing-scheme", "file:///tmp/replica"] {
            assert!(build_agent(host, Arc::new(AnonymousIdentity))
                .await
                .is_err());
            assert!(build_local_agent(host, Arc::new(AnonymousIdentity))
                .await
                .is_err());
        }
    }

    #[tokio::test]
    async fn build_agent_preserves_root_key_even_for_http() {
        let agent = build_agent("http://127.0.0.1:9", Arc::new(AnonymousIdentity))
            .await
            .unwrap();
        let default_agent = Agent::builder()
            .with_url("http://127.0.0.1:9")
            .build()
            .unwrap();
        assert_eq!(agent.read_root_key(), default_agent.read_root_key());
    }

    #[tokio::test]
    async fn build_local_agent_reports_root_key_fetch_errors() {
        let err = build_local_agent("http://127.0.0.1:9", Arc::new(AnonymousIdentity))
            .await
            .unwrap_err();
        assert!(!err.is_empty());
    }
}
