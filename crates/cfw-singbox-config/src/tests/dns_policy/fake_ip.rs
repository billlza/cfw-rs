//! The fake-IP rule answers only lookups that arrive through the tunnel. Any
//! other lookup, the controller's DNS query among them, gets the real answer.

use super::*;

/// The Tunnel projection of `source` with fake-IP DNS excluding `exclude`.
fn project_fake_ip(exclude: Value, mode: ProjectionMode, enable_ipv6: bool) -> Value {
    let mut input = source();
    input["dns"]["fake_ip"] = json!({ "exclude": exclude });
    let profile = ValidatedSingBoxProfile::parse(&input.to_string()).expect("fake-IP profile");
    let settings = EngineSettings {
        enable_ipv6,
        ..EngineSettings::default()
    };
    serde_json::from_str(
        profile
            .project(PROFILE_ID, mode, &settings)
            .expect("projected fake-IP profile")
            .as_json(),
    )
    .expect("JSON")
}

fn fake_ip_rule(runtime: &Value) -> &Value {
    let mut rules = runtime["dns"]["rules"]
        .as_array()
        .expect("DNS rules")
        .iter()
        .filter(|rule| rule["server"] == "cfw-fake-ip");
    let rule = rules.next().expect("the fake-IP rule");
    assert!(rules.next().is_none(), "one fake-IP rule");
    rule
}

fn tunnel_inbound_tag(runtime: &Value) -> &Value {
    &runtime["inbounds"]
        .as_array()
        .expect("inbounds")
        .iter()
        .find(|inbound| inbound["type"] == "tun")
        .expect("the tunnel inbound")["tag"]
}

#[test]
fn fake_ip_answers_only_lookups_that_arrive_through_the_tunnel() {
    for mode in [ProjectionMode::Tunnel, ProjectionMode::TunnelSystemProxy] {
        let runtime = project_fake_ip(json!([]), mode, false);
        assert_eq!(
            fake_ip_rule(&runtime),
            &json!({"inbound":["cfw-tunnel"],"query_type":["A"],
                "action":"route","server":"cfw-fake-ip"}),
            "{mode:?}"
        );
        assert_eq!(tunnel_inbound_tag(&runtime), "cfw-tunnel", "{mode:?}");
    }
}

#[test]
fn excluded_names_keep_the_tunnel_condition_in_the_same_rule() {
    for mode in [ProjectionMode::Tunnel, ProjectionMode::TunnelSystemProxy] {
        let runtime = project_fake_ip(json!(["+.lan"]), mode, true);
        let rule = fake_ip_rule(&runtime);
        assert_eq!(
            rule.as_object()
                .expect("rule")
                .keys()
                .map(String::as_str)
                .collect::<BTreeSet<_>>(),
            BTreeSet::from(["action", "mode", "rules", "server", "type"]),
            "{mode:?}"
        );
        assert_eq!(
            (&rule["type"], &rule["mode"], &rule["action"]),
            (&json!("logical"), &json!("and"), &json!("route")),
            "{mode:?}"
        );
        let conditions = rule["rules"].as_array().expect("conditions");
        assert_eq!(conditions.len(), 2, "{mode:?}");
        assert_eq!(
            conditions[0],
            json!({"inbound":["cfw-tunnel"],"query_type":["A","AAAA"]}),
            "{mode:?}"
        );
        assert_eq!(conditions[1]["invert"], true, "{mode:?}");
        assert_eq!(tunnel_inbound_tag(&runtime), "cfw-tunnel", "{mode:?}");
    }
}

#[test]
fn modes_without_a_tunnel_project_no_fake_ip() {
    for mode in [ProjectionMode::LocalProxy, ProjectionMode::SystemProxy] {
        let runtime = project_fake_ip(json!([]), mode, true);
        let dns = runtime["dns"].to_string();
        assert!(!dns.contains("cfw-fake-ip"), "{mode:?}: {dns}");
        assert!(!dns.contains("fakeip"), "{mode:?}: {dns}");
    }
}
