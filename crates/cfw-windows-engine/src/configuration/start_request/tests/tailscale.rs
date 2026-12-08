use super::*;
use serde_json::json;

const MODES: [ProjectionMode; 4] = [
    ProjectionMode::LocalProxy,
    ProjectionMode::SystemProxy,
    ProjectionMode::Tunnel,
    ProjectionMode::TunnelSystemProxy,
];

fn tailscale_request(mode: ProjectionMode, selected: &str) -> EngineStartRequest {
    let source = json!({
        "outbounds": [
            {"type": "direct", "tag": "local"},
            {
                "type": "tailscale", "tag": "tailnet", "exit_node": "qa-exit",
                "auth_key_credential_ref": {
                    "id": "dddddddd-dddd-4ddd-8ddd-dddddddddddd",
                    "kind": "tailscale_auth_key"
                },
                "control_server": "https://control.example.com",
                "hostname": "cfw-qa",
                "accept_routes": true,
                "exit_node_allow_lan_access": true
            },
            {"type": "selector", "tag": "main", "outbounds": ["local", "tailnet"], "default": selected}
        ],
        "route": {"final": "main"}
    });
    projected_request(
        &source.to_string(),
        mode,
        &EngineSettings::default(),
        cfw_singbox_config::TunnelStack::Gvisor,
    )
}

#[test]
fn projected_tailscale_endpoint_is_admitted_with_either_selection_in_all_four_modes() {
    for mode in MODES {
        for selected in ["tailnet", "local"] {
            let request = tailscale_request(mode, selected);
            let document: Value = serde_json::from_str(&request.config_json).unwrap();
            let selector = document["outbounds"]
                .as_array()
                .unwrap()
                .iter()
                .find(|outbound| outbound["tag"] == "main")
                .unwrap();
            assert_eq!(selector["default"], selected);
            assert_eq!(document["endpoints"][0]["type"], "tailscale");

            let checked = CheckedStartConfiguration::new(request)
                .unwrap_or_else(|error| panic!("{mode:?}, selected {selected}: {error}"));
            let references = checked.credential_references();
            assert_eq!(references.len(), 1);
            let material = [(&references[0], "tskey-auth-fixture-offline-only")];
            let prepared = if mode.has_tunnel() {
                checked.prepare_tunnel_data_plane(material)
            } else {
                checked.prepare_proxy(material)
            }
            .unwrap_or_else(|error| panic!("{mode:?}, selected {selected}: {error}"));
            assert_eq!(prepared.mode(), mode);
        }
    }
}

#[test]
fn tailscale_refuses_unowned_fields_paths_and_credentials_before_engine_checks() {
    let changes = [
        (
            "state_directory",
            json!("tailscale/bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"),
        ),
        ("state_directory", json!("tailscale/../outside")),
        ("auth_key", json!("raw-fixture-key")),
        ("system_interface", json!(true)),
        ("advertise_exit_node", json!(true)),
        ("advertise_routes", json!(["192.0.2.0/24"])),
        ("ssh_server", json!(true)),
        ("control_url", json!("http://control.example.com")),
    ];
    for mode in MODES {
        for (field, value) in &changes {
            let mut request = tailscale_request(mode, "local");
            edit(&mut request, |root| {
                root["endpoints"][0][*field] = value.clone()
            });
            assert!(
                CheckedStartConfiguration::new(request).is_err(),
                "{mode:?}: {field}"
            );
        }
        let mut request = tailscale_request(mode, "local");
        request.credential_slots.clear();
        rehash(&mut request);
        assert!(
            CheckedStartConfiguration::new(request).is_err(),
            "{mode:?}: missing auth slot"
        );
    }
}

fn peer(tag: &str) -> Value {
    json!({
        "type": "tailscale",
        "tag": tag,
        "exit_node": "qa-exit",
        "auth_key_credential_ref": {
            "id": "dddddddd-dddd-4ddd-8ddd-dddddddddddd",
            "kind": "tailscale_auth_key"
        }
    })
}

fn request_for(source: &Value, mode: ProjectionMode) -> EngineStartRequest {
    projected_request(
        &source.to_string(),
        mode,
        &EngineSettings::default(),
        cfw_singbox_config::TunnelStack::Gvisor,
    )
}

#[test]
fn tailscale_registrations_are_distinct_and_survive_reordering_and_selection() {
    let other = peer("Work");
    let home = peer("work");
    for mode in MODES {
        let project = |list: Vec<Value>, selected: &str| {
            let request = request_for(&json!({"outbounds":list,"route":{"final":selected}}), mode);
            let root: Value = serde_json::from_str(&request.config_json).unwrap();
            CheckedStartConfiguration::new(request).unwrap();
            root["endpoints"]
                .as_array()
                .unwrap()
                .iter()
                .map(|node| {
                    (
                        node["tag"].as_str().unwrap().to_owned(),
                        node["state_directory"].as_str().unwrap().to_owned(),
                    )
                })
                .collect::<std::collections::BTreeMap<_, _>>()
        };
        let directories = project(vec![home.clone(), other.clone()], "work");
        assert_ne!(directories["work"], directories["Work"], "{mode:?}");
        assert_eq!(
            project(vec![other.clone(), home.clone()], "Work"),
            directories
        );
        assert_eq!(
            project(vec![home.clone()], "work")["work"],
            directories["work"]
        );
        let source = json!({"outbounds":[home.clone(),other.clone()],"route":{"final":"Work"}});
        let mut request = request_for(&source, mode);
        edit(&mut request, |doc| {
            doc["endpoints"][1]["state_directory"] = doc["endpoints"][0]["state_directory"].clone();
        });
        assert!(CheckedStartConfiguration::new(request).is_err());
    }
}

#[test]
fn tailscale_detour_routes_are_admitted_in_all_four_modes() {
    let source = json!({
        "outbounds":[peer("tailnet"),{"type":"socks5","tag":"upstream","server":"node.example.com","server_port":1080},
            {"type":"selector","tag":"pick","outbounds":["upstream"]}],
        "detours":{"tailnet":"pick"}, "route":{"final":"tailnet"}
    });
    for mode in MODES {
        let request = request_for(&source, mode);
        let root: Value = serde_json::from_str(&request.config_json).unwrap();
        assert_eq!(root["endpoints"][0]["detour"], "pick");
        assert!(root["endpoints"][0].get("domain_resolver").is_none());
        let checked = CheckedStartConfiguration::new(request).unwrap();
        let refs = checked.credential_references();
        let key = [(&refs[0], "tskey-auth-fixture-offline-only")];
        if mode.has_tunnel() {
            checked.prepare_tunnel_data_plane(key).unwrap();
        } else {
            checked.prepare_proxy(key).unwrap();
        }
    }
}

#[test]
fn tailscale_detour_must_be_a_declared_acyclic_upstream_with_unambiguous_resolution() {
    let source = json!({"outbounds":[peer("tailnet"),
        {"type":"socks5","tag":"relay","server":"upstream.example.com","server_port":1080},
        {"type":"selector","tag":"group","outbounds":["relay"]},
        {"type":"direct","tag":"local"}],"detours":{"tailnet":"group"}});
    let original = request_for(&source, ProjectionMode::SystemProxy);
    for target in ["", "tailnet", "missing", "local"] {
        let mut candidate = original.clone();
        edit(&mut candidate, |root| {
            root["endpoints"][0]["detour"] = json!(target)
        });
        assert!(
            CheckedStartConfiguration::new(candidate).is_err(),
            "{target:?}"
        );
    }
    let mut conflict = original.clone();
    edit(&mut conflict, |root| {
        root["endpoints"][0]["domain_resolver"] = json!({"server":"resolver"})
    });
    assert!(CheckedStartConfiguration::new(conflict).is_err());
    let mut missing = original.clone();
    edit(&mut missing, |root| {
        root["endpoints"][0]
            .as_object_mut()
            .unwrap()
            .remove("detour");
    });
    assert!(CheckedStartConfiguration::new(missing).is_err());
    for member in ["tailnet", "missing"] {
        let mut candidate = original.clone();
        edit(&mut candidate, |root| {
            let group = root["outbounds"]
                .as_array_mut()
                .unwrap()
                .iter_mut()
                .find(|node| node["tag"] == "group")
                .unwrap();
            group["outbounds"] = json!([member]);
        });
        assert!(
            CheckedStartConfiguration::new(candidate).is_err(),
            "{member}"
        );
    }
}
