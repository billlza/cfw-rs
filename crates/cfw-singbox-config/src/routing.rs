//! Validated profile routing policy and its sing-box projection.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::ConfigError;
use crate::datasets::{CountryCode, Dataset, GeositeCode};
use crate::profile::{ProfileDocument, ProfileOutbound};

const MAX_RULES: usize = 8_192;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleKind {
    Domain,
    DomainSuffix,
    DomainKeyword,
    DomainRegex,
    IpCidr,
    SourceIpCidr,
    Port,
    SourcePort,
    Network,
    ProcessName,
    ProcessPath,
    GeoIp,
    GeoSite,
    RuleSet,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ProfileRule {
    #[serde(rename = "type")]
    pub(crate) kind: RuleKind,
    pub(crate) value: String,
    pub(crate) outbound: String,
    #[serde(default)]
    pub(crate) no_resolve: bool,
}

fn invalid(path: impl Into<String>, reason: &str) -> ConfigError {
    ConfigError::UnsupportedPolicyShape {
        path: path.into(),
        reason: reason.to_owned(),
    }
}

/// The stored policy and the native admission of its projected detours use
/// the same cycle and depth limits. Memoize depth even for a shared subtree.
pub(crate) fn validate_dependency_paths<'a>(
    roots: impl IntoIterator<Item = &'a str>,
    edges: impl Fn(&'a str) -> Result<Vec<&'a str>, ConfigError>,
) -> Result<(), ConfigError> {
    fn depth<'a>(
        tag: &'a str,
        edges: &impl Fn(&'a str) -> Result<Vec<&'a str>, ConfigError>,
        visiting: &mut BTreeSet<&'a str>,
        completed: &mut BTreeMap<&'a str, usize>,
    ) -> Result<usize, ConfigError> {
        if let Some(depth) = completed.get(tag) {
            return Ok(*depth);
        }
        if visiting.len() >= 32 {
            return Err(invalid(
                "$.outbounds",
                "outbound dependency depth exceeds 32",
            ));
        }
        if !visiting.insert(tag) {
            return Err(invalid("$.outbounds", "group references form a cycle"));
        }
        let mut length = 1;
        for target in edges(tag)? {
            length = length.max(1 + depth(target, edges, visiting, completed)?);
        }
        if length > 32 {
            return Err(invalid(
                "$.outbounds",
                "outbound dependency depth exceeds 32",
            ));
        }
        visiting.remove(tag);
        completed.insert(tag, length);
        Ok(length)
    }

    let mut visiting = BTreeSet::new();
    let mut completed = BTreeMap::new();
    for root in roots {
        depth(root, &edges, &mut visiting, &mut completed)?;
    }
    Ok(())
}

impl ProfileDocument {
    pub(crate) fn validate_routing(&self, tags: &BTreeSet<&str>) -> Result<(), ConfigError> {
        let by_tag: BTreeMap<_, _> = self
            .outbounds
            .iter()
            .map(|outbound| (outbound.tag(), outbound))
            .collect();
        if let Some(providers) = &self.providers {
            providers.validate(self, tags)?;
        }
        for (source, target) in &self.detours {
            if !by_tag
                .get(source.as_str())
                .is_some_and(|outbound| outbound.is_remote())
                || !by_tag.get(target.as_str()).is_some_and(|outbound| {
                    outbound.is_remote() || outbound.group_members().is_some()
                })
            {
                return Err(invalid(
                    "$.detours",
                    "a detour must connect a declared remote outbound to a remote outbound or group",
                ));
            }
        }
        for outbound in &self.outbounds {
            if let Some(outbounds) = outbound.group_members()
                && outbounds
                    .iter()
                    .any(|member| !tags.contains(member.as_str()))
            {
                return Err(invalid(
                    "$.outbounds",
                    "group member must name a declared outbound",
                ));
            }
        }
        validate_dependency_paths(by_tag.keys().copied(), |tag| {
            let outbound = by_tag
                .get(tag)
                .ok_or_else(|| invalid("$.outbounds", "undeclared outbound"))?;
            let mut edges: Vec<_> = outbound
                .group_members()
                .into_iter()
                .flatten()
                .map(String::as_str)
                .collect();
            edges.extend(self.detours.get(tag).map(String::as_str));
            Ok(edges)
        })?;
        if let Some(route) = &self.route {
            if route.rules.len() > MAX_RULES {
                return Err(invalid("$.route.rules", "routing rule count exceeds 8192"));
            }
            let mut expanded = 0usize;
            for (index, rule) in route.rules.iter().enumerate() {
                rule.validate(&format!("$.route.rules[{index}]"), tags)?;
                expanded += if rule.kind == RuleKind::RuleSet {
                    self.providers
                        .as_ref()
                        .and_then(|catalog| {
                            catalog
                                .rules
                                .iter()
                                .find(|provider| provider.name == rule.value)
                        })
                        .ok_or_else(|| {
                            invalid("$.route.rules", "rule references an undeclared provider")
                        })?
                        .rules
                        .len()
                } else {
                    1
                };
                if expanded > MAX_RULES {
                    return Err(invalid(
                        "$.route.rules",
                        "expanded provider routing rule count exceeds 8192",
                    ));
                }
            }
        }
        Ok(())
    }

    pub(crate) fn selected_route_is_remote(&self) -> bool {
        self.route_is_remote(
            self.effective_final_outbound_tag(),
            &mut std::collections::BTreeMap::new(),
        )
    }

    fn route_is_remote<'a>(
        &'a self,
        tag: &'a str,
        completed: &mut std::collections::BTreeMap<&'a str, bool>,
    ) -> bool {
        if let Some(result) = completed.get(tag) {
            return *result;
        }
        // The validated group graph is acyclic. Memoization bounds shared subgroups.
        let result = match self.outbounds.iter().find(|outbound| outbound.tag() == tag) {
            Some(ProfileOutbound::Selector {
                outbounds, default, ..
            }) => self.route_is_remote(default.as_deref().unwrap_or(&outbounds[0]), completed),
            Some(
                ProfileOutbound::UrlTest { outbounds, .. }
                | ProfileOutbound::Fallback { outbounds, .. }
                | ProfileOutbound::LoadBalance { outbounds, .. },
            ) => outbounds
                .iter()
                .all(|member| self.route_is_remote(member, completed)),
            Some(outbound) => outbound.is_remote(),
            None => unreachable!("validated route target must exist"),
        };
        completed.insert(tag, result);
        result
    }

    /// Visits every route rule in order, each `RULE-SET` reference replaced
    /// by its provider's conditions. Only for a validated document.
    fn visit_expanded_rules(&self, mut visit: impl FnMut(&ProfileRule)) {
        let Some(route) = &self.route else {
            return;
        };
        for source_rule in &route.rules {
            if source_rule.kind != RuleKind::RuleSet {
                visit(source_rule);
                continue;
            }
            let provider = self
                .providers
                .as_ref()
                .and_then(|catalog| {
                    catalog
                        .rules
                        .iter()
                        .find(|provider| provider.name == source_rule.value)
                })
                .expect("validated rule provider");
            for condition in &provider.rules {
                visit(&ProfileRule {
                    kind: condition.kind,
                    value: condition.value.clone(),
                    outbound: source_rule.outbound.clone(),
                    no_resolve: source_rule.no_resolve
                        && matches!(condition.kind, RuleKind::IpCidr | RuleKind::GeoIp),
                });
            }
        }
    }

    /// The GeoIP and GeoSite datasets the route rules download.
    pub(crate) fn route_datasets(&self) -> BTreeSet<Dataset> {
        let mut datasets = BTreeSet::new();
        self.visit_expanded_rules(|rule| datasets.extend(rule.dataset()));
        datasets
    }

    /// The route rules and the rule-set resources they download: the
    /// profile's own rules first, then `appended`, which the application adds
    /// after them (mainland China direct).
    pub(crate) fn project_rules(
        &self,
        download_outbound: &str,
        appended: &[ProfileRule],
    ) -> (Vec<Value>, Vec<Value>) {
        let mut rules = Vec::new();
        let mut datasets = BTreeSet::new();
        let mut project = |rule: &ProfileRule| {
            if !rule.no_resolve
                && matches!(
                    rule.kind,
                    RuleKind::IpCidr | RuleKind::GeoIp | RuleKind::RuleSet
                )
            {
                rules.push(json!({"action": "resolve"}));
            }
            datasets.extend(rule.dataset());
            rules.push(rule.project());
        };
        self.visit_expanded_rules(&mut project);
        appended.iter().for_each(project);
        let rule_sets = datasets
            .iter()
            .map(|dataset| dataset.resource(download_outbound))
            .collect();
        (rules, rule_sets)
    }
}

impl ProfileRule {
    /// The dataset a validated GEOIP (other than LAN) or GEOSITE rule names.
    pub(crate) fn dataset(&self) -> Option<Dataset> {
        match self.kind {
            RuleKind::GeoIp if self.value != "LAN" => {
                CountryCode::parse(&self.value).map(Dataset::GeoIp)
            }
            RuleKind::GeoSite => GeositeCode::parse(&self.value).map(Dataset::GeoSite),
            _ => None,
        }
    }

    pub(crate) fn validate(&self, path: &str, tags: &BTreeSet<&str>) -> Result<(), ConfigError> {
        if !tags.contains(self.outbound.as_str()) {
            return Err(invalid(path, "rule target must name a declared outbound"));
        }
        if self.value.is_empty()
            || self.value.len() > 2_048
            || self.value.trim() != self.value
            || self.value.chars().any(char::is_control)
        {
            return Err(invalid(
                path,
                "rule value is empty, oversized or contains control characters",
            ));
        }
        if self.no_resolve
            && !matches!(
                self.kind,
                RuleKind::IpCidr | RuleKind::GeoIp | RuleKind::RuleSet
            )
        {
            return Err(invalid(
                path,
                "no_resolve is only valid for destination IP rules",
            ));
        }
        let valid = match self.kind {
            RuleKind::IpCidr | RuleKind::SourceIpCidr => {
                self.value.split_once('/').is_some_and(|(address, prefix)| {
                    match (address.parse::<IpAddr>(), prefix.parse::<u8>()) {
                        (Ok(address), Ok(prefix)) => {
                            prefix <= if address.is_ipv4() { 32 } else { 128 }
                        }
                        _ => false,
                    }
                })
            }
            RuleKind::Port | RuleKind::SourcePort => {
                self.value.parse::<u16>().is_ok_and(|port| port > 0)
            }
            RuleKind::Network => matches!(self.value.as_str(), "tcp" | "udp"),
            RuleKind::GeoIp => {
                self.value == "LAN"
                    || (self.value.len() == 2 && self.value.bytes().all(|b| b.is_ascii_uppercase()))
            }
            RuleKind::Domain | RuleKind::DomainSuffix | RuleKind::DomainKeyword => {
                !self.value.chars().any(char::is_whitespace)
            }
            RuleKind::ProcessName => !self.value.contains('/'),
            RuleKind::ProcessPath => {
                self.value.starts_with('/') || windows_process_path(&self.value)
            }
            RuleKind::DomainRegex => regex::RegexBuilder::new(&self.value)
                .size_limit(2 * 1024 * 1024)
                .nest_limit(32)
                .build()
                .is_ok(),
            RuleKind::GeoSite => GeositeCode::parse(&self.value).is_some(),
            RuleKind::RuleSet => true,
        };
        if !valid {
            return Err(invalid(path, "rule value does not match its declared type"));
        }
        Ok(())
    }

    pub(crate) fn project(&self) -> Value {
        let key = match self.kind {
            RuleKind::Domain => "domain",
            RuleKind::DomainSuffix => "domain_suffix",
            RuleKind::DomainKeyword => "domain_keyword",
            RuleKind::DomainRegex => "domain_regex",
            RuleKind::IpCidr => "ip_cidr",
            RuleKind::SourceIpCidr => "source_ip_cidr",
            RuleKind::Port => "port",
            RuleKind::SourcePort => "source_port",
            RuleKind::Network => "network",
            RuleKind::ProcessName => "process_name",
            RuleKind::ProcessPath => "process_path",
            RuleKind::GeoIp if self.value == "LAN" => "ip_is_private",
            RuleKind::GeoIp | RuleKind::GeoSite | RuleKind::RuleSet => "rule_set",
        };
        let value = match self.kind {
            RuleKind::ProcessPath if windows_process_path(&self.value) => {
                json!(self.value.replace('/', "\\"))
            }
            RuleKind::GeoIp if self.value == "LAN" => Value::Bool(true),
            RuleKind::GeoIp | RuleKind::GeoSite => {
                json!(self.dataset().expect("validated dataset rule").tag())
            }
            RuleKind::Port | RuleKind::SourcePort => {
                json!(self.value.parse::<u16>().expect("validated rule port"))
            }
            _ => json!(self.value),
        };
        json!({key: value, "action": "route", "outbound": self.outbound})
    }
}

// Imported policies are portable. Path::is_absolute would depend on the
// machine doing the import. Only accept rooted drive paths with a filename.
fn windows_process_path(value: &str) -> bool {
    let [drive, b':', b'\\' | b'/', ..] = value.as_bytes() else {
        return false;
    };
    drive.is_ascii_alphabetic()
        && value[3..].split(['\\', '/']).all(|component| {
            !component.is_empty()
                && !component.ends_with(['.', ' '])
                && !component.contains([':', '*', '?', '"', '<', '>', '|'])
        })
}
