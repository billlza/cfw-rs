//! An explicitly launched, throwaway macOS application. No end-user login
//! registration, profile store or previously saved address may be used.
#[path = "../../../apps/cfw-tauri-shell/src/connection_diagnostics/mod.rs"]
mod connection_diagnostics;
#[path = "../../../apps/cfw-tauri-shell/src/transport_security.rs"]
mod transport_security;

use cfw_platform::{MacOsPlatformService, ServiceModeStatus};
use connection_diagnostics::{DiagnosticsGate, DnsReport, IpInformation, Route};
use std::{env, path::PathBuf, time::Duration};
use uuid::Uuid;

fn login_item() -> Result<(), &'static str> {
    use ServiceModeStatus::*;
    let platform = MacOsPlatformService;
    let before = platform.login_item_status();
    if !matches!(before, NotFound | NotRegistered) {
        return Err("unexpected preexisting registration");
    }
    let registration = platform.enable_login_item();
    let observed = platform.login_item_status();
    // Even an ambiguous registration response must be reconciled.
    platform
        .disable_login_item()
        .map_err(|_| "unregistration failed")?;
    let after = platform.login_item_status();
    if !matches!(after, NotRegistered | NotFound) {
        return Err("login item remained installed");
    }
    let registered = registration.map_err(|_| "registration rejected")?;
    if registered != observed || !matches!(observed, Enabled | RequiresApproval) {
        return Err("registration state mismatch");
    }
    println!("SMAppService {before:?} -> {observed:?} -> {after:?}");
    println!("MAC SYSTEM PASS login startAtLogin");
    Ok(())
}

async fn observe() -> Result<(), String> {
    let gate = DiagnosticsGate::default();
    let baseline = gate.network_revision()?;
    let request = Uuid::new_v4();
    let mut activity = gate.begin(request, false)?;
    // Poll the production HTTP operation, cancel that exact lease, then
    // require a distinct operation to be admitted without a stale token.
    {
        let mut job = Box::pin(connection_diagnostics::run_connectivity(Route::System));
        tokio::select! {
            biased;
            _ = &mut job => return Err("probe completed before cancellation".into()),
            _ = tokio::task::yield_now() => {}
        }
        gate.cancel(request)?;
        activity
            .cancelled
            .changed()
            .await
            .map_err(|_| "diagnostic gate disconnected")?;
        if !*activity.cancelled.borrow() {
            return Err("cancel was not observed".into());
        }
    }
    drop(activity);
    println!("MAC SYSTEM PASS diagnostic-cancel");
    let report = {
        let _lease = gate.begin(Uuid::new_v4(), false)?;
        connection_diagnostics::run_connectivity(Route::System).await?
    };
    let result = serde_json::to_value(&report).map_err(|_| "invalid report")?;
    // The view distinguishes three wire tags. Only the system route is
    // exercised on this runner, which has no signed NetworkExtension.
    for (route, expected) in [
        (report.route, serde_json::json!({"kind":"system"})),
        (Route::Tunnel, serde_json::json!({"kind":"tunnel"})),
        (
            Route::EngineProxy { port: 7890 },
            serde_json::json!({"kind":"engine_proxy","port":7890}),
        ),
    ] {
        if serde_json::to_value(route).map_err(|_| "route serialization")? != expected {
            return Err("unexpected diagnostic route metadata".into());
        }
    }
    let responses = report
        .services
        .iter()
        .filter(|item| {
            serde_json::to_value(&item.response).is_ok_and(|v| v["value"]["http_status"].is_u64())
        })
        .count();
    println!(
        "MAC SYSTEM HTTP responses {responses}/{}",
        report.services.len()
    );
    if responses > 0 {
        println!("MAC SYSTEM PASS diagnostic-run")
    }
    {
        let _lease = gate.begin(Uuid::new_v4(), false)?;
        let result = connection_diagnostics::udp::check(&gate).await;
        match result {
            Ok(probe) => {
                let fields = serde_json::to_value(probe).map_err(|_| "invalid UDP observation")?;
                for key in ["ipv4", "ipv6"] {
                    let state = fields[key]["status"].as_str().ok_or("missing UDP status")?;
                    println!("MAC SYSTEM UDP {key} {state}");
                }
            }
            Err(reason) => return Err(format!("UDP check failed: {reason}")),
        }
    }
    let dns: Result<DnsReport, _> = {
        let _lease = gate.begin(Uuid::new_v4(), false)?;
        connection_diagnostics::run_dns_check(Route::System, &gate).await
    };
    let dns_ok = match dns {
        Ok(summary) => {
            println!(
                "MAC SYSTEM DNS resolvers {} failures {}",
                summary.resolvers.len(),
                summary.lookup_failures
            );
            !summary.resolvers.is_empty()
        }
        Err(reason) => {
            println!("MAC SYSTEM DNS unavailable {reason}");
            false
        }
    };
    if dns_ok {
        println!("MAC SYSTEM PASS diagnostic-dns")
    }
    let ip = result["routed_egress"]["value"]["ip"]
        .as_str()
        .ok_or("executor exit not observed")?
        .parse()
        .map_err(|_| "bad address")?;
    if gate.network_revision()? != baseline {
        return Err("network changed".into());
    }
    // The only lookup target is the disposable worker's newly observed exit.
    let info: IpInformation = {
        let _lease = gate.begin(Uuid::new_v4(), true)?;
        match connection_diagnostics::lookup_ip(Route::System, ip).await {
            Ok(info) => info,
            Err("provider_rate_limited") => {
                gate.block_lookup()?;
                return Err("provider_rate_limited".into());
            }
            Err(error) => return Err(error.into()),
        }
    };
    if info.ip != ip {
        return Err("address did not match".into());
    }
    println!("MAC SYSTEM PASS information");
    if !dns_ok || responses == 0 {
        return Err("external observations incomplete".into());
    }
    Ok(())
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), String> {
    for (key, value) in [
        ("GITHUB_ACTIONS", "true"),
        ("RUNNER_ENVIRONMENT", "github-hosted"),
        ("CFW_HOSTED_INTERACTIONS", "1"),
    ] {
        if env::var(key).as_deref() != Ok(value) {
            return Err("hosted opt-in required".into());
        }
    }
    let root =
        PathBuf::from(env::var_os("RUNNER_TEMP").ok_or("missing runner temporary directory")?);
    let expected = root.join("DesktopInteraction.app/Contents/MacOS/observe");
    if !root.is_absolute()
        || env::current_exe().map_err(|_| "cannot verify executable")?
            != expected
                .canonicalize()
                .map_err(|_| "missing validation bundle")?
    {
        return Err("unexpected host".into());
    }
    let login = login_item();
    if let Err(error) = login {
        println!("MAC SYSTEM login failed {error}");
    }
    let probes = tokio::time::timeout(Duration::from_secs(75), observe())
        .await
        .map_err(|_| "system probes exceeded deadline")?;
    probes?;
    login.map_err(str::to_owned)
}
