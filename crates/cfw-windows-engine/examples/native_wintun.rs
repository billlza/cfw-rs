//! Opted-in disposable Windows driver lifecycle probe, never a product entrypoint.
fn main() {
    #[cfg(windows)]
    if let Err(error) = run() {
        eprintln!("native Wintun validation failed: {error}");
        std::process::exit(1);
    }
    #[cfg(not(windows))]
    {
        eprintln!("native Wintun validation requires Windows");
        std::process::exit(1);
    }
}

#[cfg(windows)]
fn run() -> Result<(), String> {
    let arguments = std::env::args().skip(1).collect::<Vec<_>>();
    if arguments.first().map(String::as_str) != Some("--engine-forwarding") {
        return cfw_windows_engine::native_wintun_validation::run(&arguments);
    }
    let mut network = cfw_platform::WindowsNetworkRevision::default();
    let before = network.read().map_err(|error| error.to_string())?;
    cfw_windows_engine::native_wintun_validation::run(&arguments)?;
    // The opted-in fixture installed and retired IPv4/IPv6 addresses and host
    // routes on its own adapter. The production observer must see the change.
    let after = network.read().map_err(|error| error.to_string())?;
    if after <= before {
        return Err("IP Helper did not report changes during the Wintun fixture".into());
    }
    println!("Diagnostic network revision during the forwarding check: {before} -> {after}");
    Ok(())
}
