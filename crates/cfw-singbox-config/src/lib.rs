//! Validation and deterministic projection for the supported sing-box subset.
//!
//! The application owns listeners, logging, experimental APIs, and privileged
//! selectors. Imported profiles may only describe routing and outbound policy.

mod capacity;
mod controller;
pub use capacity::{
    MAX_CREDENTIAL_VAULT_BINDINGS, MAX_GROUP_MEMBERSHIPS, MAX_PROXY_GROUPS, MAX_PROXY_NODES,
    MAX_SUBSCRIPTION_SOURCE_BYTES,
};
mod credentials;
mod datasets;
mod dns_leak;
mod dns_policy;
mod domain_pattern;
mod engine_settings;
mod lan;
pub use lan::{LAN_INBOUND_TAG, access_rule as lan_access_rule};
mod mainland;
pub use engine_settings::{EngineLogLevel, LanProxySettings, RuntimePreferences};
mod error;
mod profile;
mod profile_projection;
mod profile_validation;
mod projection;
mod providers;
pub use domain_pattern::DomainPattern;
mod release_dns;
mod release_packet;
mod routing;
mod tailscale_state;
mod validation;
pub use tailscale_state::SavedTailscaleState;
mod webrtc_leak;

/// Product-owned minimum for every remote TLS connection emitted by the
/// runtime projection. Profiles deliberately cannot override this policy.
/// BCP 195 interoperability floor. TLS 1.3 is negotiated whenever the peer
/// supports it; rustls does not offer obsolete protocol versions or cipher
/// suites. QUIC protocols independently require TLS 1.3.
pub const MINIMUM_REMOTE_TLS_VERSION: &str = "1.2";

pub use controller::{
    CLASH_API_ADDRESS, ClashApiEndpoint, DEFAULT_CLASH_API_PORT, MIN_CLASH_API_PORT,
};
pub use credentials::{
    CredentialAudience, CredentialBinding, CredentialKind, CredentialRef, CredentialSecret,
    CredentialSlot, CredentialSlotError, CredentialTarget, InvalidCredentialAudience,
    InvalidCredentialRef, InvalidCredentialSecret, MAX_CREDENTIAL_SLOTS,
    validate_slots as validate_credential_slots,
};
pub use error::{ConfigError, ProfileParseError};
pub use profile::{MAX_OUTBOUNDS, UtlsFingerprint};
pub use profile_projection::AppSelector;
pub use profile_validation::{
    is_projected_tailscale_endpoint, validate_projected_tailscale_detours,
};
pub use projection::{
    AuthenticatedDnsServer, CONFIGURATION_IDENTITY_SCHEMA_VERSION, DEFAULT_MIXED_PORT,
    EngineSettings, ProjectedConfig, ProjectionMode, ProxyProbe, ROUTING_CACHE_PATH,
    SYSTEM_PROXY_INBOUND_TAG, TUNNEL_ADDRESS_PLAN, TUNNEL_INBOUND_TAG, TunnelAddressPlan,
    TunnelStack, configuration_identity_digest,
};
pub use release_dns::ReleaseDnsEvidenceCase;
pub use release_packet::{
    DirectIpv4HostRoutes, RELEASE_PACKET_TRANSPORT_IPV4, ReleasePacketEvidenceCase,
};
pub use validation::{
    MAX_ENGINE_CONFIG_BYTES, MAX_PROFILE_BYTES, MAX_PROFILE_NODES, ValidatedSingBoxProfile,
    canonicalize as canonicalize_configuration_value, sha256_hex,
};

#[cfg(test)]
mod tests;

pub use providers::{
    CompiledProviderFilter, MAX_PROVIDER_RULES, MAX_PROVIDERS, ProviderCatalog, ProviderFilter,
    ProviderGroup, ProviderHealthCheck, ProviderMember, ProviderRule, ProviderRuleBehavior,
    ProviderRuleFormat, ProviderSource, ProxyProvider, RuleProvider, validate_expected_status,
};
pub use routing::RuleKind;
