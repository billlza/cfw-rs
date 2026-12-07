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
