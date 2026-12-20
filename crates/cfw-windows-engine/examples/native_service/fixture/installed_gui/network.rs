//! Real traffic through the listener selected by the installed GUI. Proxy
//! options are compared without putting raw proxy/PAC strings in artifacts.
use super::*;
use cfw_windows_engine::{ProxySettings, WindowsSystemProxy};
use std::{collections::BTreeSet, io::Read};

fn connect_observation(address: std::net::SocketAddr, seconds: u64) -> serde_json::Value {
    let started = std::time::Instant::now();
    let result = std::net::TcpStream::connect_timeout(&address, Duration::from_secs(seconds));
    match result {
        Ok(_) => serde_json::json!({
            "address": address, "timeout_ms": seconds * 1000,
            "elapsed_ms": started.elapsed().as_millis(), "outcome": "connected"
        }),
        Err(error) => serde_json::json!({
            "address": address, "timeout_ms": seconds * 1000,
            "elapsed_ms": started.elapsed().as_millis(), "outcome": "error",
            "kind": format!("{:?}", error.kind()), "raw_os_error": error.raw_os_error(),
            "message": error.to_string(), "connection_refused": error.kind() == io::ErrorKind::ConnectionRefused
        }),
    }
}

fn listener_observation(port: u16) -> Result<BTreeSet<(u32, std::net::SocketAddr)>> {
    cfw_windows_engine::observe_tcp_listeners_at_port(port).map_err(|error| error.to_string())
}

/// Nothing listens at `address` and a connection to it is refused. `name`
/// names the retained observation.
pub(super) fn verify_closed_listener(
    source: &str,
    receipts: &Path,
    name: &str,
    address: std::net::SocketAddr,
) -> Result<()> {
    let before = listener_observation(address.port())?;
    // Native target/control observations at abe0692d both timed out at 2 s,
    // then returned WSAECONNREFUSED just after 2 s with a 5 s deadline. Keep
    // the bounded refusal requirement and independently require no listeners.
    let primary = connect_observation(address, 5);
    let after = listener_observation(address.port())?;
    write(
        receipts,
        &format!("{name}-listener-observation.json"),
        &serde_json::json!({
            "source": source, "primary": primary, "listeners_before": before, "listeners_after": after,
            "release_accepted": false
        }),
    )?;
    if primary["connection_refused"].as_bool() == Some(true)
        && before.is_empty()
        && after.is_empty()
    {
        return Ok(());
    }

    // Preserve the primary failure. A known listener followed by
    // its close distinguishes host connect timing from a surviving product
    // listener. Control/repeated attempts are diagnostics, never acceptance fallback.
    let control = std::net::TcpListener::bind(std::net::SocketAddr::from(([127, 0, 0, 1], 0)))
        .map_err(|error| error.to_string())?;
    let control_address = control.local_addr().map_err(|error| error.to_string())?;
    let observed = cfw_windows_engine::observe_tcp_listeners_at_port(control_address.port())
        .map_err(|error| error.to_string())?;
    if !observed.contains(&(std::process::id(), control_address)) {
        return Err("native TCP table did not observe the live control listener".into());
    }
    drop(control);
    let control_before = listener_observation(control_address.port())?;
    let control_short = connect_observation(control_address, 2);
    let control_extended = connect_observation(control_address, 5);
    let target_extended = connect_observation(address, 5);
    write(
        receipts,
        &format!("{name}-listener-diagnostics.json"),
        &serde_json::json!({
            "source": source, "primary": primary,
            "known_listener_while_open": observed, "known_listener_after_close": control_before,
            "control_short": control_short, "control_extended": control_extended,
            "target_extended": target_extended,
            "target_listeners_after": listener_observation(address.port())?,
            "control_listeners_after": listener_observation(control_address.port())?,
            "primary_failure_preserved": true, "release_accepted": false
        }),
    )?;
    Err(format!(
        "stopped GUI listener release is unproven: probe={primary}, before={before:?}, after={after:?}"
    ))
}

pub(super) fn proxy_snapshot() -> Result<ProxySettings> {
    let directory = tempfile::tempdir().map_err(|e| e.to_string())?;
    let observed = (|| {
        let proxy =
            WindowsSystemProxy::new(&directory.path().join("proxy")).map_err(|e| e.to_string())?;
        proxy.snapshot().map_err(|e| e.to_string())
    })();
    let cleanup = directory.close().map_err(|e| e.to_string());
    match (observed, cleanup) {
        (Ok(snapshot), Ok(())) => Ok(snapshot),
        (Err(error), Ok(())) | (Ok(_), Err(error)) => Err(error),
        (Err(error), Err(cleanup)) => Err(format!("{error}; proxy observation cleanup: {cleanup}")),
    }
}

pub(super) fn proxy_digest(snapshot: &ProxySettings) -> Result<String> {
    Ok(cfw_singbox_config::sha256_hex(
        &serde_json::to_vec(snapshot).map_err(|e| e.to_string())?,
    ))
}

/// The GUI this scenario launched, verified as the installed desktop in the
/// observer's own user session at medium integrity.
pub(super) struct ObservedGui {
    pub(super) pid: u32,
    pub(super) process: NativePeerProcess,
    image: PathBuf,
    launch: serde_json::Value,
}
impl ObservedGui {
    pub(super) fn open(source: &str, receipts: &Path) -> Result<Self> {
        let installed = cfw_windows_engine::runtime_host::InstalledRuntime::open()
            .map_err(|e| e.to_string())?;
        let _image = installed.desktop().map_err(|e| e.to_string())?;
        let file = std::fs::File::open(receipts.join("launch.json")).map_err(|e| e.to_string())?;
        let mut bytes = Vec::new();
        file.take(16 * 1024 + 1)
            .read_to_end(&mut bytes)
            .map_err(|e| e.to_string())?;
        if bytes.len() > 16 * 1024 {
            return Err("GUI launch receipt exceeds its bound".into());
        }
        let launch: serde_json::Value =
            serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
        let pid = launch["process_id"]
            .as_u64()
            .and_then(|value| u32::try_from(value).ok())
            .filter(|value| *value != 0)
            .ok_or("invalid GUI launch process")?;
        let process = NativePeerProcess::open(pid).map_err(|e| e.to_string())?;
        let observer = NativePeerProcess::open(std::process::id()).map_err(|e| e.to_string())?;
        let image = cfw_windows_engine::runtime_host::InstalledRuntime::desktop_path()
            .map_err(|e| e.to_string())?
            .canonicalize()
            .map_err(|e| e.to_string())?;
        if launch["source"].as_str() != Some(source)
            || launch["process_creation_time"].as_u64()
                != Some(process.identity().process_creation_time())
            || process.identity().user_session() != observer.identity().user_session()
            || process.identity().integrity_rid() != 0x2000
        {
            return Err("traffic observation does not match the launched GUI user session".into());
        }
        let gui = Self {
            pid,
            process,
            image,
            launch,
        };
        gui.recheck("network probe GUI image differs from the installed desktop")?;
        Ok(gui)
    }
    /// This public observation revalidates identity/liveness on the retained
    /// process object before and after querying its image, without reopening PID.
    pub(super) fn recheck(&self, failure: &str) -> Result<()> {
        if self
            .process
            .observed_image_path()
            .map_err(|e| e.to_string())?
            .canonicalize()
            .map_err(|e| e.to_string())?
            != self.image
        {
            return Err(failure.into());
        }
        Ok(())
    }
    pub(super) fn original_proxy_digest(&self) -> Result<&str> {
        self.launch["user_proxy_before_sha256"]
            .as_str()
            .ok_or_else(|| "missing original user proxy digest".into())
    }
}

/// A tunnel changes the UDP route source to its own non-private address.
/// For the WinINet origin, use the private interface that already served a
/// successful standalone proxy probe for this GUI. Never bind to the tunnel,
/// accept a caller-selected destination, or substitute a direct HTTP fetch.
fn wininet_origin(
    source: &str,
    receipts: &Path,
    gui: &ObservedGui,
    port: u16,
) -> Result<(std::net::Ipv4Addr, bool)> {
    let local = super::super::user_agent::fixture_route_address()?;
    if local != super::super::tunnel_probe::adapter_address()? {
        return Ok((local, false));
    }
    let file = std::fs::File::open(receipts.join("system-http-probe.json"))
        .map_err(|e| format!("missing pre-tunnel proxy observation: {e}"))?;
    let mut data = Vec::new();
    file.take(16 * 1024 + 1)
        .read_to_end(&mut data)
        .map_err(|e| e.to_string())?;
    if data.len() > 16 * 1024 {
        return Err("pre-tunnel proxy observation exceeds its bound".into());
    }
    let prior: serde_json::Value = serde_json::from_slice(&data).map_err(|e| e.to_string())?;
    if prior["document"] != "cfw-installed-gui-network-probe-v1"
        || prior["source"] != source
        || prior["operation"] != "system-http"
        || prior["gui_process_id"] != gui.pid
        || prior["gui_process_creation_time"] != gui.process.identity().process_creation_time()
        || prior["original_user_proxy_sha256"] != gui.original_proxy_digest()?
        || prior["proxy_address"] != format!("127.0.0.1:{port}")
        || prior["wininet_via_proxy_verified"] != true
        || prior["wininet_request_flags"]
            .as_u64()
            .is_none_or(|flags| flags & 4 == 0)
        || prior["tunnel_route_observed"] != false
    {
        return Err("pre-tunnel proxy observation is not bound to the live GUI".into());
    }
    let origin = prior["wininet_origin"]
        .as_str()
        .ok_or("missing pre-tunnel HTTP origin")?
        .parse()
        .map_err(|_| "invalid pre-tunnel HTTP origin")?;
    Ok((origin, true))
}

pub(super) fn probe(operation: &str, port: &str, label: Option<&str>) -> Result<()> {
    if !["http", "closed", "system-http"].contains(&operation) {
        return Err("unknown GUI network probe".into());
    }
    let name = receipt_name(operation, label)?;
    let (source, receipts) = validation_context()?;
    let port: u16 = port.parse().map_err(|_| "invalid GUI proxy port")?;
    if port == 0 {
        return Err("GUI proxy port must be nonzero".into());
    }
    let observed = ObservedGui::open(&source, &receipts)?;
    let pid = observed.pid;
    let gui = &observed.process;
    let before = proxy_snapshot()?;
    let digest = proxy_digest(&before)?;
    let original_digest = observed.original_proxy_digest()?;
    let system_proxy = operation == "system-http";
    let native_user_proxy = if system_proxy {
        let state =
            cfw_windows_engine::observe_lan_proxy_state().map_err(|error| error.to_string())?;
        let ports =
            cfw_windows_engine::observe_lan_proxy_ports().map_err(|error| error.to_string())?;
        if !state.manual_proxy_enabled
            || state.auto_config_enabled
            || state.auto_detect_enabled
            || ports != BTreeSet::from([port])
            || digest == original_digest
        {
            return Err(
                "GUI SystemProxy did not install the expected manual proxy endpoint".into(),
            );
        }
        Some(
            serde_json::json!({"manual_proxy_enabled":state.manual_proxy_enabled,
            "auto_config_enabled":state.auto_config_enabled,"auto_detect_enabled":state.auto_detect_enabled,
            "ports":ports}),
        )
    } else {
        if original_digest != digest {
            return Err("the user proxy options differ from the original before the probe".into());
        }
        None
    };
    let address = std::net::SocketAddr::from(([127, 0, 0, 1], port));
    let mut wininet_origin_address = None;
    let mut tunnel_route_observed = false;
    let wininet_request_flags = if system_proxy {
        let (local, through_tunnel) = wininet_origin(&source, &receipts, &observed, port)?;
        wininet_origin_address = Some(local);
        tunnel_route_observed = through_tunnel;
        Some(super::super::user_agent::system_proxy_traffic(local)?)
    } else if operation == "http" {
        super::super::user_agent::traffic(address)?;
        None
    } else {
        verify_closed_listener(&source, &receipts, name, address)?;
        None
    };
    observed.recheck("network probe GUI image changed during observation")?;
    if proxy_snapshot()? != before {
        return Err(format!(
            "user proxy options changed during the {operation} probe"
        ));
    }
    write(
        &receipts,
        &format!("{name}-probe.json"),
        &serde_json::json!({
            "document": "cfw-installed-gui-network-probe-v1", "source": source,
            "operation": operation,
            "gui_process_id": pid, "gui_process_creation_time": gui.identity().process_creation_time(),
            "gui_same_user_session": true, "proxy_address": address.to_string(),
            "http_forwarding_verified": operation != "closed", "listener_refused": operation == "closed",
            "user_proxy_sha256": digest,
            "user_proxy_unchanged": !system_proxy, "original_user_proxy_sha256":original_digest,
            "system_proxy_applied":system_proxy,"applied_user_proxy_unchanged":system_proxy,
            "native_user_proxy":native_user_proxy,
            "wininet_origin": wininet_origin_address, "tunnel_route_observed": tunnel_route_observed,
            "wininet_request_flags":wininet_request_flags,"wininet_via_proxy_verified":system_proxy,
            "release_accepted": false
        }),
    )
}

/// The GUI's TUN Mode, observed from the same user session: while it is on,
/// the installation's adapter exists, Windows routes the probe host into it
/// and a plain HTTP fetch leaves from the adapter's own address; once it is
/// off, the adapter is gone. TUN Mode never touches the user proxy options.
/// The receipt carries the IPv4 MTU Windows reports for the adapter.
pub(super) fn tunnel_probe(operation: &str, installation: &str, label: Option<&str>) -> Result<()> {
    use super::super::tunnel_probe::{
        adapter_luid, best_route, fetch_through_tunnel, interface_mtu, resolve,
    };
    let on = match operation {
        "tunnel-http" => true,
        "tunnel-closed" => false,
        _ => return Err("unknown GUI tunnel probe".into()),
    };
    let name = receipt_name(operation, label)?;
    let (source, receipts) = validation_context()?;
    let installation =
        uuid::Uuid::parse_str(installation).map_err(|_| "invalid GUI installation identity")?;
    let observed = ObservedGui::open(&source, &receipts)?;
    let before = proxy_snapshot()?;
    let digest = proxy_digest(&before)?;
    if digest != observed.original_proxy_digest()? {
        return Err("TUN Mode changed the original user proxy options".into());
    }
    let adapter = cfw_windows_engine::tunnel::adapter_guid(installation);
    let luid = adapter_luid(adapter)?;
    let mtu = luid.map(interface_mtu).transpose()?;
    let target = resolve()?;
    let route = best_route(target)?;
    let local = if on {
        let luid = luid.ok_or("the GUI's tunnel adapter is absent while TUN Mode is on")?;
        if route != luid {
            return Err(format!(
                "the system route to {target} does not enter the GUI's tunnel adapter"
            ));
        }
        Some(fetch_through_tunnel(target)?.local.to_string())
    } else {
        if luid.is_some() {
            return Err("the GUI's tunnel adapter remained after TUN Mode was turned off".into());
        }
        None
    };
    observed.recheck("tunnel probe GUI image changed during observation")?;
    if proxy_snapshot()? != before {
        return Err(format!(
            "user proxy options changed during the {operation} probe"
        ));
    }
    write(
        &receipts,
        &format!("{name}-probe.json"),
        &serde_json::json!({
            "document": "cfw-installed-gui-tunnel-probe-v1", "source": source,
            "operation": operation,
            "gui_process_id": observed.pid,
            "gui_process_creation_time": observed.process.identity().process_creation_time(),
            "gui_same_user_session": true, "installation_id": installation,
            "adapter": adapter, "adapter_luid": luid, "adapter_absent": luid.is_none(),
            "adapter_mtu": mtu,
            "target": target, "route_luid": route, "route_entered_tunnel": on,
            "local_address": local, "http_through_tunnel_verified": on,
            "user_proxy_sha256": digest, "user_proxy_unchanged": true,
            "release_accepted": false
        }),
    )
}

/// The GUI's TUN Mode and System Proxy together, observed from the same user
/// session: the installation's adapter exists, Windows routes the probe host
/// into it and a plain HTTP fetch leaves from the adapter's own address,
/// while this user's proxy options name exactly the run's own loopback
/// listener and that listener forwards a request.
pub(super) fn combined_probe(installation: &str, port: &str) -> Result<()> {
    use super::super::tunnel_probe::{adapter_luid, best_route, fetch_through_tunnel, resolve};
    let (source, receipts) = validation_context()?;
    let installation =
        uuid::Uuid::parse_str(installation).map_err(|_| "invalid GUI installation identity")?;
    let port: u16 = port.parse().map_err(|_| "invalid GUI proxy port")?;
    if port == 0 {
        return Err("GUI proxy port must be nonzero".into());
    }
    let observed = ObservedGui::open(&source, &receipts)?;
    let before = proxy_snapshot()?;
    let digest = proxy_digest(&before)?;
    let original_digest = observed.original_proxy_digest()?;
    let state = cfw_windows_engine::observe_lan_proxy_state().map_err(|e| e.to_string())?;
    let ports = cfw_windows_engine::observe_lan_proxy_ports().map_err(|e| e.to_string())?;
    if !state.manual_proxy_enabled
        || state.auto_config_enabled
        || state.auto_detect_enabled
        || ports != BTreeSet::from([port])
        || digest == original_digest
    {
        return Err("the GUI's combined mode did not install its manual proxy endpoint".into());
    }
    let adapter = cfw_windows_engine::tunnel::adapter_guid(installation);
    let luid =
        adapter_luid(adapter)?.ok_or("the GUI's tunnel adapter is absent in the combined mode")?;
    let target = resolve()?;
    let route = best_route(target)?;
    if route != luid {
        return Err(format!(
            "the system route to {target} does not enter the GUI's tunnel adapter"
        ));
    }
    let local = fetch_through_tunnel(target)?.local.to_string();
    let address = std::net::SocketAddr::from(([127, 0, 0, 1], port));
    super::super::user_agent::traffic(address)?;
    observed.recheck("combined probe GUI image changed during observation")?;
    if proxy_snapshot()? != before {
        return Err("user proxy options changed during the combined probe".into());
    }
    write(
        &receipts,
        "combined-http-probe.json",
        &serde_json::json!({
            "document": "cfw-installed-gui-combined-probe-v1", "source": source,
            "gui_process_id": observed.pid,
            "gui_process_creation_time": observed.process.identity().process_creation_time(),
            "gui_same_user_session": true, "installation_id": installation,
            "adapter": adapter, "adapter_luid": luid, "target": target, "route_luid": route,
            "route_entered_tunnel": true, "local_address": local,
            "http_through_tunnel_verified": true,
            "proxy_address": address.to_string(), "http_forwarding_verified": true,
            "system_proxy_applied": true,
            "native_user_proxy": {"manual_proxy_enabled": state.manual_proxy_enabled,
                "auto_config_enabled": state.auto_config_enabled,
                "auto_detect_enabled": state.auto_detect_enabled, "ports": ports},
            "user_proxy_sha256": digest, "original_user_proxy_sha256": original_digest,
            "release_accepted": false
        }),
    )
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ExitNetworkExpectation {
    source: String,
    gui_process_id: u32,
    gui_process_creation_time: u64,
    proxy_port: u16,
    mode: String,
}

/// Called by the launcher only after its retained GUI process signaled with
/// exit code zero. A declared active-Quit case must also restore its original
/// proxy snapshot and release the selected listener; other scenarios omit it.
pub(super) fn verify_exit_network(
    source: &str,
    receipts: &Path,
    pid: u32,
    created: u64,
    original: &ProxySettings,
) -> Result<()> {
    let file = match std::fs::File::open(receipts.join("exit-network-expectation.json")) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error.to_string()),
    };
    let mut bytes = Vec::new();
    file.take(4097)
        .read_to_end(&mut bytes)
        .map_err(|error| error.to_string())?;
    if bytes.len() > 4096 {
        return Err("GUI exit network expectation exceeds its bound".into());
    }
    let expected: ExitNetworkExpectation =
        serde_json::from_slice(&bytes).map_err(|error| error.to_string())?;
    if expected.source != source
        || expected.gui_process_id != pid
        || expected.gui_process_creation_time != created
        || expected.proxy_port == 0
        || expected.mode != "system_proxy"
    {
        return Err("active GUI exit observation differs from the retained process".into());
    }
    if proxy_snapshot()? != *original {
        return Err("active GUI exit did not restore the original user proxy".into());
    }
    let address = std::net::SocketAddr::from(([127, 0, 0, 1], expected.proxy_port));
    verify_closed_listener(source, receipts, "closed", address)?;
    if proxy_snapshot()? != *original {
        return Err("original user proxy changed during post-exit listener observation".into());
    }
    write(
        receipts,
        "exit-network.json",
        &serde_json::json!({
            "source":source,"gui_process_id":pid,"gui_process_creation_time":created,
            "mode":"system_proxy","proxy_address":address.to_string(),
            "observed_after_retained_gui_exit":true,"listener_refused":true,
            "original_user_proxy_restored":true,"user_proxy_sha256":proxy_digest(original)?,
            "release_accepted":false
        }),
    )
}
