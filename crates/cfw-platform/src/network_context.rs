//! Read-only physical network identity for explicit application policies. TUN,
//! loopback, bridge and virtual interfaces never become an automation trigger.
use serde::{Deserialize, Serialize};

#[cfg(target_os = "macos")]
mod physical;
#[cfg(target_os = "macos")]
mod system;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkKind {
    Wifi,
    Wired,
}

/// Name-specific failure after the hardware interface was identified.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", content = "detail", rename_all = "snake_case")]
pub enum WifiNameIssue {
    PermissionDenied,
    Unavailable(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct NetworkContext {
    pub interface: String,
    pub kind: NetworkKind,
    pub ssid: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ssid_issue: Option<WifiNameIssue>,
    /// Addresses establish link eligibility and are kept out of the UI.
    #[serde(skip)]
    pub addresses: Vec<String>,
}

/// Called only by the visible Wi-Fi permission button, on the app main thread.
#[cfg(target_os = "macos")]
pub fn request_wifi_name_access() -> anyhow::Result<()> {
    system::request_wifi_name_access()
}

#[cfg(windows)]
pub fn request_wifi_name_access() -> anyhow::Result<()> {
    crate::windows::network::request_wifi_name_access()
}

#[cfg(not(any(target_os = "macos", windows)))]
pub fn request_wifi_name_access() -> anyhow::Result<()> {
    anyhow::bail!("Wi-Fi name access is unsupported on this platform")
}

#[cfg(target_os = "macos")]
pub fn current_network_context() -> anyhow::Result<Option<NetworkContext>> {
    physical::current_context(&system::LiveNetwork::open()?)
}

#[cfg(windows)]
pub fn current_network_context() -> anyhow::Result<Option<NetworkContext>> {
    crate::windows::network::current_network_context()
}

#[cfg(not(any(target_os = "macos", windows)))]
pub fn current_network_context() -> anyhow::Result<Option<NetworkContext>> {
    anyhow::bail!("physical network observation is unsupported on this platform")
}

/// WinRT may enumerate multiple historical profiles for the same adapter.
/// A failed observation cannot establish uniqueness.
#[cfg(any(windows, test))]
pub(crate) fn unique_active_wifi<T>(
    profiles: &[T],
    active: impl Fn(&T) -> anyhow::Result<bool>,
) -> anyhow::Result<Option<&T>> {
    let mut found = None;
    for profile in profiles {
        if active(profile)? && found.replace(profile).is_some() {
            anyhow::bail!("multiple active Wi-Fi profiles claim the selected interface");
        }
    }
    Ok(found)
}

#[test]
fn only_one_active_wifi_profile_can_supply_the_name() {
    let select = |values: &[i32]| {
        unique_active_wifi(values, |&level| match level {
            0 => Ok(false),
            1 | 2 => Ok(true),
            _ => anyhow::bail!("observation failed"),
        })
        .map(|profile| profile.copied())
    };
    for rows in [&[0, 1][..], &[1, 0], &[0, 1, 0], &[1]] {
        assert_eq!(select(rows).unwrap(), Some(1));
    }
    for rows in [&[][..], &[0], &[0, 0]] {
        assert_eq!(select(rows).unwrap(), None);
    }
    for rows in [&[1, 2][..], &[1, 0, 2], &[-1, 1], &[1, -1]] {
        assert!(select(rows).is_err());
    }
}
