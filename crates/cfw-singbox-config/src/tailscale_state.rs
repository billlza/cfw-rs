//! Stable registration ownership is independent of endpoint order and the
//! selected exit node. The previous Mac layout stored one tsnet identity per profile.
use crate::{ConfigError, CredentialRef, ValidatedSingBoxProfile, profile::ProfileOutbound};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

/// Explicit envelope metadata when the historical interpretation (the only
/// Tailscale endpoint, if any) would identify the wrong registration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum SavedTailscaleState {
    PerEndpoint,
    LegacyEndpoint(String),
}

pub(crate) fn endpoint_key(tag: &str, credential: &CredentialRef, control: Option<&str>) -> String {
    let mut hash = Sha256::new();
    hash.update(b"cfw-tailscale-registration-v1\0");
    for field in [tag, credential.id(), control.unwrap_or_default()] {
        hash.update((field.len() as u64).to_be_bytes());
        hash.update(field.as_bytes());
    }
    crate::validation::hex_digest(&hash.finalize())
}

pub(crate) fn scoped_directory(profile_id: &str, key: &str) -> String {
    format!("tailscale/{profile_id}-{key}")
}

impl ValidatedSingBoxProfile {
    fn tailscale_keys(&self) -> impl Iterator<Item = String> + '_ {
        self.document
            .outbounds
            .iter()
            .filter_map(|node| match node {
                ProfileOutbound::Tailscale {
                    tag,
                    auth_key_credential_ref,
                    control_server,
                    ..
                } => Some(endpoint_key(
                    tag,
                    auth_key_credential_ref,
                    control_server.as_deref(),
                )),
                _ => None,
            })
    }

    fn single_tailscale_key(&self) -> Option<String> {
        let mut keys = self.tailscale_keys();
        let first = keys.next()?;
        keys.next().is_none().then_some(first)
    }

    /// Omit the field whenever the old canonical envelope already represents
    /// this binding. Reconstructing its bytes for recovery must remain exact.
    pub fn saved_tailscale_state(&self) -> Option<SavedTailscaleState> {
        if self.legacy_tailscale_owner == self.single_tailscale_key() {
            return None;
        }
        Some(match &self.legacy_tailscale_owner {
            Some(owner) => SavedTailscaleState::LegacyEndpoint(owner.clone()),
            None => SavedTailscaleState::PerEndpoint,
        })
    }

    pub fn with_saved_tailscale_state(
        mut self,
        saved: Option<&SavedTailscaleState>,
    ) -> Result<Self, ConfigError> {
        self.legacy_tailscale_owner = match saved {
            None => self.single_tailscale_key(),
            Some(SavedTailscaleState::PerEndpoint) => None,
            Some(SavedTailscaleState::LegacyEndpoint(owner))
                if self.tailscale_keys().any(|key| &key == owner) =>
            {
                Some(owner.clone())
            }
            _ => return Err(invalid_binding()),
        };
        if self.saved_tailscale_state().as_ref() != saved {
            return Err(invalid_binding());
        }
        Ok(self)
    }

    /// Once an owner is removed, no new node can inherit the retired identity.
    pub fn inherit_tailscale_state(&mut self, previous: &Self) {
        self.legacy_tailscale_owner = previous
            .legacy_tailscale_owner
            .as_ref()
            .filter(|owner| {
                self.tailscale_keys()
                    .any(|key| key.as_str() == owner.as_str())
            })
            .cloned();
    }
}

fn invalid_binding() -> ConfigError {
    ConfigError::UnsupportedPolicyShape {
        path: "tailscale_state".into(),
        reason: "invalid stored Tailscale registration owner".into(),
    }
}
