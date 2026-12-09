//! Check projected Tailscale resources before the Windows engine opens them.
use super::{validate_server_name, validate_tailscale_control_server, validate_tailscale_hostname};
use crate::ConfigError;
use serde_json::Value;
use std::collections::BTreeMap;

/// Recognizes the secret-free userspace endpoint emitted by the profile
/// projection. The native caller separately verifies the matching vault slot.
pub fn is_projected_tailscale_endpoint(
    endpoint: &Value,
    audience: &crate::CredentialAudience,
    credential: &crate::CredentialRef,
) -> bool {
    let Some(fields) = endpoint.as_object() else {
        return false;
    };
    let Some(tag) = endpoint["tag"].as_str() else {
        return false;
    };
    let key =
        crate::tailscale_state::endpoint_key(tag, credential, endpoint["control_url"].as_str());
    let route_valid = match (fields.get("domain_resolver"), fields.get("detour")) {
        (Some(resolver), None) => resolver.is_object(),
        (None, Some(detour)) => detour
            .as_str()
            .is_some_and(|name| super::validate_tag(name, "detour").is_ok()),
        _ => false,
    };
    let valid_exit = endpoint["exit_node"]
        .as_str()
        .is_some_and(|name| validate_server_name(name, "exit_node").is_ok());

    endpoint["type"] == "tailscale"
        && super::validate_tag(tag, "tag").is_ok()
        && credential.kind() == crate::CredentialKind::TailscaleAuthKey
        && valid_exit
        && endpoint["state_directory"]
            == crate::tailscale_state::scoped_directory(audience.profile_id(), &key)
        && endpoint["auth_key"] == ""
        && route_valid
        && fields.iter().all(|(name, value)| match name.as_str() {
            "type" | "tag" | "exit_node" | "state_directory" | "auth_key" | "domain_resolver"
            | "detour" => true,
            "accept_routes" | "exit_node_allow_lan_access" => value == true,
            "control_url" => value
                .as_str()
                .is_some_and(|url| validate_tailscale_control_server(url, "control_url").is_ok()),
            "hostname" => value
                .as_str()
                .is_some_and(|name| validate_tailscale_hostname(name, "hostname").is_ok()),
            _ => false,
        })
}

/// Inspect only dependencies reachable from a Tailscale detour. Generated
/// app selectors elsewhere may add a layer to a valid 32-deep source graph.
pub fn validate_projected_tailscale_detours(
    endpoints: &[Value],
    outbounds: &[Value],
) -> Result<(), ConfigError> {
    if !endpoints
        .iter()
        .any(|endpoint| endpoint["type"] == "tailscale")
    {
        return Ok(());
    }
    let invalid = || {
        super::unsupported_shape(
            "$.detours",
            "invalid projected Tailscale detour target or group",
        )
    };
    let mut nodes = BTreeMap::new();
    for node in endpoints.iter().chain(outbounds) {
        let tag = node["tag"].as_str().ok_or_else(invalid)?;
        if nodes.insert(tag, node).is_some() {
            return Err(invalid());
        }
    }
    let roots = nodes
        .iter()
        .filter(|(_, node)| node["type"] == "tailscale" && node.get("detour").is_some())
        .map(|(&tag, _)| tag);
    crate::routing::validate_dependency_paths(roots, |tag| {
        let node = nodes.get(tag).ok_or_else(invalid)?;
        let kind = node["type"].as_str().ok_or_else(invalid)?;
        let mut edges = Vec::new();
        if matches!(kind, "selector" | "urltest" | "fallback" | "loadbalance") {
            let members = node["outbounds"].as_array().ok_or_else(invalid)?;
            if members.is_empty() || node.get("detour").is_some() {
                return Err(invalid());
            }
            for member in members {
                edges.push(member.as_str().ok_or_else(invalid)?);
            }
        } else if !matches!(
            kind,
            "direct"
                | "block"
                | "socks"
                | "http"
                | "shadowsocks"
                | "vmess"
                | "vless"
                | "trojan"
                | "hysteria2"
                | "anytls"
                | "tuic"
                | "wireguard"
                | "tailscale"
        ) {
            return Err(invalid());
        }
        if let Some(detour) = node.get("detour") {
            let next = detour.as_str().ok_or_else(invalid)?;
            let upstream = nodes.get(next).ok_or_else(invalid)?;
            if matches!(kind, "direct" | "block")
                || matches!(upstream["type"].as_str(), Some("direct" | "block"))
            {
                return Err(invalid());
            }
            edges.push(next);
        }
        Ok(edges)
    })
}
