//! Explicit user automation policy. No policy is enabled by default, and an
//! unobservable SSID cannot satisfy a named-network rule.
use cfw_engine_api::EngineMode;
use cfw_platform::{NetworkContext, NetworkKind};
use global_hotkey::hotkey::{HotKey as Shortcut, Modifiers};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// What a shortcut without one of the three keys is told. The keys carry the
/// names the Settings dialog gives them on this platform.
#[cfg(target_os = "macos")]
const REQUIRED_KEYS_REFUSAL: &str = "global shortcuts require Control, Option or Command";
#[cfg(windows)]
const REQUIRED_KEYS_REFUSAL: &str = "global shortcuts require Control, Alt or Super (Windows key)";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ShortcutAction {
    ShowDashboard,
    ToggleCore,
    ToggleSystemProxy,
    ToggleTunnel,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ShortcutBinding {
    pub action: ShortcutAction,
    pub shortcut: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum NetworkMatch {
    Wifi,
    Wired,
    Ssid { name: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct NetworkRule {
    pub network: NetworkMatch,
    pub mode: EngineMode,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AutomationPreferences {
    pub shortcuts: Vec<ShortcutBinding>,
    pub network_enabled: bool,
    pub network_rules: Vec<NetworkRule>,
}

impl AutomationPreferences {
    pub fn validate(&self) -> Result<Vec<(Shortcut, ShortcutAction)>, String> {
        if self.shortcuts.len() > 4 || self.network_rules.len() > 16 {
            return Err("automation preferences exceed their size limits".into());
        }
        if self.network_enabled && self.network_rules.is_empty() {
            return Err("add a network rule before enabling automation".into());
        }
        let mut ids = BTreeSet::new();
        let mut actions = BTreeSet::new();
        let mut shortcuts = Vec::new();
        for binding in &self.shortcuts {
            if binding.shortcut.len() > 96 {
                return Err("shortcut is too long".into());
            }
            let shortcut: Shortcut = binding
                .shortcut
                .parse()
                .map_err(|error| format!("invalid shortcut: {error}"))?;
            if !shortcut
                .mods
                .intersects(Modifiers::CONTROL | Modifiers::ALT | Modifiers::SUPER)
            {
                return Err(REQUIRED_KEYS_REFUSAL.into());
            }
            if !ids.insert(shortcut.id()) || !actions.insert(binding.action) {
                return Err("shortcut keys and actions must be unique".into());
            }
            shortcuts.push((shortcut, binding.action));
        }
        let mut matches = BTreeSet::new();
        for rule in &self.network_rules {
            let key = match &rule.network {
                NetworkMatch::Wifi => "wifi".to_string(),
                NetworkMatch::Wired => "wired".to_string(),
                NetworkMatch::Ssid { name } => {
                    if name.is_empty() || name.len() > 32 || name.chars().any(char::is_control) {
                        return Err(
                            "Wi-Fi names must contain 1–32 UTF-8 bytes without control characters"
                                .into(),
                        );
                    }
                    format!("ssid:{name}")
                }
            };
            if !matches.insert(key) {
                return Err("network rules must not repeat the same match".into());
            }
        }
        Ok(shortcuts)
    }

    pub(super) fn active_rules(&self) -> &[NetworkRule] {
        if self.network_enabled {
            &self.network_rules
        } else {
            &[]
        }
    }
}

/// If a name is unavailable, all possible earlier named matches must agree
/// with the generic Wi-Fi action before that action is safe to apply.
fn mode_for(rules: &[NetworkRule], network: &NetworkContext) -> Option<EngineMode> {
    for (index, rule) in rules.iter().enumerate() {
        match &rule.network {
            NetworkMatch::Wired if network.kind == NetworkKind::Wired => return Some(rule.mode),
            NetworkMatch::Wifi if network.kind == NetworkKind::Wifi => {
                let ambiguous = network.ssid.is_none()
                    && rules[..index].iter().any(|earlier| {
                        matches!(earlier.network, NetworkMatch::Ssid { .. })
                            && earlier.mode != rule.mode
                    });
                return (!ambiguous).then_some(rule.mode);
            }
            NetworkMatch::Ssid { name }
                if network.kind == NetworkKind::Wifi && network.ssid.as_ref() == Some(name) =>
            {
                return Some(rule.mode);
            }
            _ => {}
        }
    }
    None
}

/// The controls start with saved settings that [`AutomationPreferences::validate`]
/// takes. Settings that it refuses cannot be read.
impl crate::checked_settings::SettingsCheck for AutomationPreferences {
    fn check(&self) -> Result<(), String> {
        self.validate().map(drop)
    }
}

#[derive(Clone, PartialEq, Eq)]
struct NetworkIdentity {
    interface: String,
    kind: NetworkKind,
    ssid: Option<String>,
}

impl NetworkIdentity {
    fn matches(&self, network: &NetworkContext) -> bool {
        self.interface == network.interface
            && self.kind == network.kind
            && !matches!((&self.ssid, &network.ssid), (Some(a), Some(b)) if a != b)
    }
}

/// Require two consecutive observations. A confirmed disconnect or a different
/// physical network re-arms the rule; changes to addresses or SSID visibility
/// on the same link preserve a consumed action, including a manual override.
#[derive(Default)]
pub(super) struct NetworkEdge {
    candidate: Option<Option<NetworkIdentity>>,
    consumed: Option<NetworkIdentity>,
    sampled: bool,
}

impl NetworkEdge {
    pub(super) fn changed_network(&self, network: Option<&NetworkContext>) -> bool {
        match (&self.candidate, network) {
            (Some(Some(old)), Some(new)) => !old.matches(new),
            (Some(Some(_)), None) | (Some(None), Some(_)) => true,
            _ => false,
        }
    }

    pub(super) fn observe(
        &mut self,
        network: Option<NetworkContext>,
        rules: &[NetworkRule],
    ) -> Option<EngineMode> {
        let previous = self.candidate.as_ref().and_then(Option::as_ref);
        let identity = network.as_ref().map(|network| NetworkIdentity {
            interface: network.interface.clone(),
            kind: network.kind,
            ssid: network.ssid.clone().or_else(|| {
                previous
                    .filter(|old| old.matches(network))
                    .and_then(|old| old.ssid.clone())
            }),
        });
        if !self.sampled || self.candidate.as_ref() != Some(&identity) {
            self.candidate = Some(identity);
            self.sampled = true;
            return None;
        }
        let Some(network) = network else {
            self.consumed = None;
            return None;
        };
        if self
            .consumed
            .as_ref()
            .is_some_and(|old| old.matches(&network))
        {
            self.consumed = identity;
            return None;
        }
        self.consumed = None;
        let mode = mode_for(rules, &network)?;
        self.consumed = identity;
        Some(mode)
    }

    pub(super) fn uncertain(&mut self) {
        self.sampled = false;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn wifi(ssid: Option<&str>) -> NetworkContext {
        NetworkContext {
            interface: "en0".into(),
            kind: NetworkKind::Wifi,
            ssid: ssid.map(str::to_string),
            ssid_issue: None,
            addresses: vec!["192.168.1.2".into()],
        }
    }
    #[test]
    fn named_networks_require_an_observed_name_and_preserve_rule_order() {
        let prefs = AutomationPreferences {
            network_enabled: true,
            network_rules: vec![
                NetworkRule {
                    network: NetworkMatch::Ssid {
                        name: "Home".into(),
                    },
                    mode: EngineMode::LocalProxy,
                },
                NetworkRule {
                    network: NetworkMatch::Wifi,
                    mode: EngineMode::Tunnel,
                },
            ],
            ..Default::default()
        };
        prefs.validate().unwrap();
        assert_eq!(
            mode_for(prefs.active_rules(), &wifi(Some("Home"))),
            Some(EngineMode::LocalProxy)
        );
        assert_eq!(mode_for(prefs.active_rules(), &wifi(None)), None);
        let named = AutomationPreferences {
            network_rules: prefs.network_rules[..1].to_vec(),
            ..prefs
        };
        assert_eq!(mode_for(named.active_rules(), &wifi(None)), None);
    }
    #[test]
    fn network_edges_debounce_and_never_retry_after_manual_stop_or_unknown_reads() {
        let mut edge = NetworkEdge::default();
        let n = Some(wifi(Some("Home")));
        let rules = &[NetworkRule {
            network: NetworkMatch::Wifi,
            mode: EngineMode::Tunnel,
        }];
        assert!(edge.observe(n.clone(), rules).is_none());
        assert!(edge.observe(n.clone(), rules).is_some());
        assert!(edge.observe(n.clone(), rules).is_none());
        edge.uncertain();
        assert!(edge.observe(n.clone(), rules).is_none());
        assert!(edge.observe(n.clone(), rules).is_none());
        assert!(edge.observe(None, rules).is_none());
        assert!(edge.observe(None, rules).is_none());
        assert!(edge.observe(n.clone(), rules).is_none());
        assert!(edge.observe(n, rules).is_some());
    }
    #[test]
    fn unknown_names_cannot_change_first_match_precedence() {
        let generic = NetworkRule {
            network: NetworkMatch::Wifi,
            mode: EngineMode::Tunnel,
        };
        let mut named = NetworkRule {
            network: NetworkMatch::Ssid {
                name: "Home".into(),
            },
            mode: EngineMode::Off,
        };
        assert_eq!(
            mode_for(&[generic.clone(), named.clone()], &wifi(None)),
            Some(EngineMode::Tunnel)
        );
        assert_eq!(
            mode_for(&[named.clone(), generic.clone()], &wifi(None)),
            None
        );
        named.mode = EngineMode::Tunnel;
        assert_eq!(
            mode_for(&[named, generic], &wifi(None)),
            Some(EngineMode::Tunnel)
        );
    }

    #[test]
    fn intermittent_name_access_does_not_rearm_but_a_different_observed_name_does() {
        let mut edge = NetworkEdge::default();
        let rules = [NetworkRule {
            network: NetworkMatch::Wifi,
            mode: EngineMode::Tunnel,
        }];
        let mut sample = |name| edge.observe(Some(wifi(name)), &rules);
        assert_eq!(sample(Some("Home")), None);
        assert_eq!(sample(Some("Home")), Some(EngineMode::Tunnel));
        for name in [None, None, Some("Home"), Some("Home"), None] {
            assert_eq!(sample(name), None);
        }
        assert_eq!(sample(Some("Office")), None);
        assert_eq!(sample(Some("Office")), Some(EngineMode::Tunnel));
    }

    #[test]
    fn shortcut_alias_collisions_and_plain_typing_are_rejected() {
        for keys in [["Control+A", "Ctrl+A"], ["A", "Alt+B"]] {
            let prefs = AutomationPreferences {
                shortcuts: vec![
                    ShortcutBinding {
                        action: ShortcutAction::ToggleCore,
                        shortcut: keys[0].into(),
                    },
                    ShortcutBinding {
                        action: ShortcutAction::ShowDashboard,
                        shortcut: keys[1].into(),
                    },
                ],
                ..Default::default()
            };
            assert!(prefs.validate().is_err());
        }
    }
    #[test]
    fn a_shortcut_without_a_required_key_is_refused_in_this_platforms_words() {
        let prefs = AutomationPreferences {
            shortcuts: vec![ShortcutBinding {
                action: ShortcutAction::ToggleCore,
                shortcut: "Shift+F9".into(),
            }],
            ..Default::default()
        };
        let refusal = prefs.validate().unwrap_err();
        #[cfg(target_os = "macos")]
        assert_eq!(
            refusal,
            "global shortcuts require Control, Option or Command"
        );
        #[cfg(windows)]
        assert_eq!(
            refusal,
            "global shortcuts require Control, Alt or Super (Windows key)"
        );
    }

    #[test]
    fn address_rotation_on_one_physical_network_does_not_trigger_a_rule() {
        let mut network = wifi(Some("Home"));
        let rules = &[NetworkRule {
            network: NetworkMatch::Wifi,
            mode: EngineMode::Tunnel,
        }];
        let mut edge = NetworkEdge::default();
        assert!(edge.observe(Some(network.clone()), rules).is_none());
        assert!(edge.observe(Some(network.clone()), rules).is_some());
        network.addresses = vec!["192.0.2.3".into(), "2001:db8::1".into()];
        assert!(edge.observe(Some(network.clone()), rules).is_none());
        assert!(
            edge.observe(Some(network), rules).is_none(),
            "DHCP or IPv6 rotation repeated a consumed rule"
        );
    }
}
