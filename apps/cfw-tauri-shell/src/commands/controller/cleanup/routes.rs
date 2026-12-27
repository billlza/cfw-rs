//! The pinned engine reports the selected outbound chain leaf first. Its
//! connection rule is either "final" or the exact /rules payload and action
//! joined by " => ". Compare whole identities, never substrings of user tags.
use std::collections::{HashMap, HashSet};

use cfw_controller::{Connection, ControllerClient, ProxyGroup, RouteTarget, RulesSnapshot};

use super::{STALE, ipc_error};

const UNAVAILABLE: &str =
    "Cannot identify the affected routes. Previous connections were left open.";

pub(super) enum RetiredRoutes {
    Selector {
        group: String,
        selected: String,
        members: HashSet<String>,
    },
    Mode {
        rules: HashMap<String, bool>,
    },
}

impl RetiredRoutes {
    pub(super) async fn read(
        client: &ControllerClient,
        target: &RouteTarget,
    ) -> Result<Self, String> {
        match target {
            RouteTarget::Selector {
                group,
                previous,
                selected,
            } => {
                let snapshot = client.proxies().await.map_err(ipc_error)?;
                let active = snapshot
                    .groups
                    .into_iter()
                    .find(|g| g.name == *group)
                    .ok_or(STALE)?;
                Self::selector(active, previous, selected)
            }
            RouteTarget::Mode { previous, selected } => {
                let rules = client.rules().await.map_err(ipc_error)?;
                let active = client
                    .configs()
                    .await
                    .map_err(ipc_error)?
                    .mode
                    .ok_or(STALE)?;
                if !active.eq_ignore_ascii_case(selected) {
                    return Err(STALE.into());
                }
                Self::mode(rules, previous, selected)
            }
        }
    }

    pub(super) fn selector(
        group: ProxyGroup,
        previous: &str,
        selected: &str,
    ) -> Result<Self, String> {
        if group.now.as_deref() != Some(selected) {
            return Err(STALE.into());
        }
        let members: HashSet<_> = group.options.into_iter().collect();
        if !members.contains(previous) || !members.contains(selected) || previous == selected {
            return Err(UNAVAILABLE.into());
        }
        Ok(Self::Selector {
            group: group.name,
            selected: selected.to_owned(),
            members,
        })
    }

    // A bare mode rule diverts everything that reaches it. A matching
    // higher-priority rule (e.g. an independent port rule) remains in force.
    // Rule mode normally has no explicit catch-all: it resumes ordinary rules.
    pub(super) fn mode(
        snapshot: RulesSnapshot,
        previous: &str,
        selected: &str,
    ) -> Result<Self, String> {
        let mut active = None;
        let mut mode_rules = HashMap::new();
        for (i, entry) in snapshot.rules.iter().enumerate() {
            let Some(mode) = entry.payload.strip_prefix("clash_mode=") else {
                continue;
            };
            if !["Direct", "Rule", "Global"]
                .iter()
                .any(|m| mode.eq_ignore_ascii_case(m))
            {
                continue;
            }
            if entry.kind != "default"
                || !entry.proxy.starts_with("route(")
                || !entry.proxy.ends_with(')')
            {
                return Err(UNAVAILABLE.into());
            }
            if mode_rules.insert(mode.to_ascii_lowercase(), i).is_some() {
                return Err(UNAVAILABLE.into());
            }
            if mode.eq_ignore_ascii_case(selected) {
                active = Some(i);
            }
        }
        if previous.eq_ignore_ascii_case(selected)
            || (active.is_none() && !selected.eq_ignore_ascii_case("Rule"))
            || (!previous.eq_ignore_ascii_case("Rule")
                && !mode_rules.contains_key(&previous.to_ascii_lowercase()))
        {
            return Err(UNAVAILABLE.into());
        }
        let mut rules = HashMap::new();
        rules.insert("final".to_owned(), active.is_some());
        for (i, entry) in snapshot.rules.into_iter().enumerate() {
            let key = format!("{} => {}", entry.payload, entry.proxy);
            // A rapid switch can supersede a callback before it runs. A
            // connection on any inactive bare mode can no longer be selected.
            let inactive = Some(i) != active && mode_rules.values().any(|position| *position == i);
            let affected = inactive || active.is_some_and(|position| i > position);
            if let Some(earlier) = rules.insert(key, affected)
                && affected != earlier
            {
                return Err(UNAVAILABLE.into());
            }
        }
        Ok(Self::Mode { rules })
    }

    pub(super) fn contains(&self, connection: &Connection) -> Result<bool, String> {
        let chain = &connection.chains;
        let mut seen = HashSet::new();
        if chain.is_empty() || chain.iter().any(|tag| tag.is_empty() || !seen.insert(tag)) {
            return Err(UNAVAILABLE.into());
        }
        match self {
            Self::Selector {
                group,
                selected,
                members,
            } => {
                let Some(index) = chain.iter().position(|tag| tag == group) else {
                    return Ok(false);
                };
                // Compare the direct child even for nested selectors, groups
                // sharing a leaf, and a group reached from several parents.
                let member = index
                    .checked_sub(1)
                    .and_then(|i| chain.get(i))
                    .ok_or(UNAVAILABLE)?;
                if !members.contains(member) {
                    return Err(UNAVAILABLE.into());
                }
                Ok(member != selected)
            }
            Self::Mode { rules } => rules
                .get(&connection.rule)
                .copied()
                .ok_or_else(|| UNAVAILABLE.into()),
        }
    }
}
