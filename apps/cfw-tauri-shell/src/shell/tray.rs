//! The menu bar tray: its actions, its proxy groups and the menu built from
//! the engine's state.

use super::*;

pub(super) const TRAY_DASHBOARD_ID: &str = "dashboard";
pub(super) const TRAY_ABOUT_ID: &str = "tray-about";
pub(super) const TRAY_QUIT_ID: &str = "tray-quit";
pub(super) const TRAY_DIAGNOSTICS_ID: &str = "tray-diagnostic-logs";
pub(super) const TRAY_RELOAD_ID: &str = "tray-reload-dashboard";
/// Bounds on what a controller response may add to the menu bar. A hostile or
/// broken controller cannot grow the tray without limit.
pub(super) const MAX_TRAY_GROUPS: usize = 24;
pub(super) const MAX_TRAY_GROUP_OPTIONS: usize = 64;
pub(super) const MAX_TRAY_LABEL_CHARS: usize = 64;
/// Prefix of generated proxy menu ids. Group and node names never appear in an
/// id, so a name cannot be parsed back out of one or smuggle a separator.
pub(super) const TRAY_PROXY_ID_PREFIX: &str = "cfw-proxy-";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum TrayAction {
    OpenPage(MainPage),
    Quit,
    ProxySelection,
    Engine(TrayEngineAction),
    OpenDiagnostics,
    ReloadDashboard,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TrayEngineAction {
    StartCore,
    StopCore,
    SystemProxy(bool),
    Tunnel(bool),
    RouteMode(&'static str),
}

pub(super) fn tray_action(id: &str) -> TrayAction {
    match id {
        TRAY_DASHBOARD_ID => TrayAction::OpenPage(MainPage::General),
        TRAY_ABOUT_ID => TrayAction::OpenPage(MainPage::Feedback),
        TRAY_QUIT_ID => TrayAction::Quit,
        TRAY_DIAGNOSTICS_ID => TrayAction::OpenDiagnostics,
        TRAY_RELOAD_ID => TrayAction::ReloadDashboard,
        "core-start" => TrayAction::Engine(TrayEngineAction::StartCore),
        "core-stop" => TrayAction::Engine(TrayEngineAction::StopCore),
        "proxy-enable" => TrayAction::Engine(TrayEngineAction::SystemProxy(true)),
        "proxy-disable" => TrayAction::Engine(TrayEngineAction::SystemProxy(false)),
        "tun-enable" => TrayAction::Engine(TrayEngineAction::Tunnel(true)),
        "tun-disable" => TrayAction::Engine(TrayEngineAction::Tunnel(false)),
        "route-rule" => TrayAction::Engine(TrayEngineAction::RouteMode("rule")),
        "route-global" => TrayAction::Engine(TrayEngineAction::RouteMode("global")),
        "route-direct" => TrayAction::Engine(TrayEngineAction::RouteMode("direct")),
        _ => TrayAction::ProxySelection,
    }
}

/// Group and node behind each generated proxy menu id.
#[derive(Default)]
pub(crate) struct TrayMenuState {
    selections: Mutex<BTreeMap<String, TrayProxySelection>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct TrayProxySelection {
    pub(super) group: String,
    pub(super) proxy: String,
}

impl TrayMenuState {
    pub(super) fn replace(
        &self,
        selections: BTreeMap<String, TrayProxySelection>,
    ) -> Result<(), String> {
        let mut stored = self
            .selections
            .lock()
            .map_err(|_| "tray menu state is unavailable".to_owned())?;
        *stored = selections;
        Ok(())
    }

    pub(super) fn resolve(&self, id: &str) -> Option<TrayProxySelection> {
        self.selections.lock().ok()?.get(id).cloned()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct TrayProxyGroup {
    pub(super) name: String,
    pub(super) now: Option<String>,
    pub(super) options: Vec<String>,
    pub(super) selectable: bool,
}

/// Bounded, sanitised tray view of a controller proxies snapshot.
pub(super) fn tray_proxy_groups(snapshot: ProxiesSnapshot) -> Vec<TrayProxyGroup> {
    snapshot
        .groups
        .into_iter()
        .filter(|group| is_tray_label(&group.name))
        .take(MAX_TRAY_GROUPS)
        .map(|group| TrayProxyGroup {
            selectable: group.kind.eq_ignore_ascii_case("selector"),
            now: group.now.filter(|now| {
                is_tray_label(now) && group.options.iter().any(|option| option == now)
            }),
            options: group
                .options
                .into_iter()
                .filter(|option| is_tray_label(option))
                .take(MAX_TRAY_GROUP_OPTIONS)
                .collect(),
            name: group.name,
        })
        .filter(|group| !group.options.is_empty())
        .collect()
}

/// Menu labels come from a controller response, so they are bounded and free of
/// control characters before they can reach AppKit.
pub(super) fn is_tray_label(value: &str) -> bool {
    !value.is_empty()
        && value.chars().count() <= MAX_TRAY_LABEL_CHARS
        && !value.chars().any(char::is_control)
}

pub(crate) fn build_tray(app: &AppHandle) -> Result<(), String> {
    let snapshot = app
        .state::<crate::engine::ManagedEngine>()
        .coordinator
        .snapshot();
    build_tray_menu(app, &snapshot, &[], None)?;
    start_tray_state_updates(app.clone());
    Ok(())
}
pub(super) fn build_tray_menu(
    app: &AppHandle,
    snapshot: &EngineSnapshot,
    groups: &[TrayProxyGroup],
    route_mode: Option<&str>,
) -> Result<(), String> {
    let ready = ready_mode(
        app.state::<crate::engine::ManagedEngine>()
            .coordinator
            .runtime_platform(),
        snapshot,
    );
    let mut items = Vec::new();
    let mut add = |id: &str, label: &str, enabled: bool, checked: bool| {
        items.push(serde_json::json!({"id":id,"title":crate::i18n::text(app,label),"enabled":enabled,"checked":checked}))
    };
    add(TRAY_DASHBOARD_ID, "Dashboard", true, false);
    add(TRAY_RELOAD_ID, "Reload dashboard", true, false);
    add(TRAY_DIAGNOSTICS_ID, "Open diagnostic logs…", true, false);
    add(
        "core-start",
        "Start local core",
        snapshot.desired_mode == EngineMode::Off,
        false,
    );
    add(
        "core-stop",
        "Stop core",
        snapshot.desired_mode != EngineMode::Off || snapshot.state != EngineState::Off,
        false,
    );
    let proxy = ready.is_some_and(EngineMode::system_proxy_enabled);
    let tunnel = ready.is_some_and(EngineMode::tunnel_enabled);
    add(
        if proxy {
            "proxy-disable"
        } else {
            "proxy-enable"
        },
        "System Proxy",
        true,
        proxy,
    );
    add(
        if tunnel { "tun-disable" } else { "tun-enable" },
        "TUN Mode",
        true,
        tunnel,
    );
    for (id, label) in [
        ("route-global", "Global"),
        ("route-rule", "Rule"),
        ("route-direct", "Direct"),
    ] {
        add(
            id,
            label,
            ready.is_some(),
            route_mode.is_some_and(|mode| mode.eq_ignore_ascii_case(label)),
        );
    }
    add(TRAY_ABOUT_ID, "About", true, false);
    add(TRAY_QUIT_ID, "Quit", true, false);
    let mut selections = BTreeMap::new();
    let token = uuid::Uuid::new_v4();
    for (i, group) in groups.iter().enumerate() {
        for (j, name) in group.options.iter().enumerate() {
            let id = format!("{TRAY_PROXY_ID_PREFIX}{token}-{i}-{j}");
            items.push(serde_json::json!({"id":id,"group":group.name,"title":name,"enabled":group.selectable,"checked":group.now.as_ref()==Some(name)}));
            if group.selectable {
                selections.insert(
                    id,
                    TrayProxySelection {
                        group: group.name.clone(),
                        proxy: name.clone(),
                    },
                );
            }
        }
    }
    app.state::<TrayMenuState>().replace(selections)?;
    app.emit("tray", items)
}
