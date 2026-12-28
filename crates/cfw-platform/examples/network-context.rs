//! Read-only integration check. The network name and addresses stay private.
use cfw_platform::{NetworkContext, NetworkKind, WifiNameIssue};
use std::{io::BufRead, process::ExitCode, thread};

fn main() -> anyhow::Result<ExitCode> {
    let mut args = std::env::args_os().skip(1);
    let mode = args.next();
    anyhow::ensure!(
        args.next().is_none(),
        "provide the expected name only on standard input"
    );
    if let Some(flag) = mode {
        if flag == "--sample" {
            return observe(None);
        }
        anyhow::ensure!(flag == "--check-wifi", "use --sample or --check-wifi");
        eprintln!("Enter the expected current Wi-Fi name locally. Share only the result.");
        let expected = read_name(std::io::stdin().lock())?;
        return observe(Some(&expected));
    }
    match cfw_platform::current_network_context()? {
        Some(network) => println!(
            "physical_network={:?} interface={} ssid_available={} address_count={}",
            network.kind,
            network.interface,
            network.ssid.is_some(),
            network.addresses.len()
        ),
        None => println!("physical_network=disconnected"),
    }
    Ok(ExitCode::SUCCESS)
}

// Names are entered on stdin, never in the command line or the result.
// A hosted virtual interface and a permission refusal are both insufficient
// evidence for a claim about a physical Wi-Fi name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Sample {
    NoPhysicalNetwork,
    Wired,
    PermissionDenied,
    Unavailable,
    Wifi,
    Matched,
    Mismatch,
}

fn classify(current: Option<&NetworkContext>, expected: Option<&str>) -> anyhow::Result<Sample> {
    let Some(network) = current else {
        return Ok(Sample::NoPhysicalNetwork);
    };
    match (network.kind, &network.ssid, &network.ssid_issue) {
        (NetworkKind::Wired, None, None) => Ok(Sample::Wired),
        (NetworkKind::Wifi, Some(name), None) if !name.is_empty() => Ok(match expected {
            None => Sample::Wifi,
            Some(want) if want == name => Sample::Matched,
            Some(_) => Sample::Mismatch,
        }),
        (NetworkKind::Wifi, None, Some(WifiNameIssue::PermissionDenied)) => {
            Ok(Sample::PermissionDenied)
        }
        (NetworkKind::Wifi, None, Some(WifiNameIssue::Unavailable(_))) => Ok(Sample::Unavailable),
        _ => anyhow::bail!("inconsistent physical network observation"),
    }
}

fn read_name(input: impl BufRead) -> anyhow::Result<String> {
    let mut name = String::new();
    input.take(35).read_line(&mut name)?;
    if name.ends_with('\n') {
        name.pop();
        if name.ends_with('\r') {
            name.pop();
        }
    }
    anyhow::ensure!(
        !name.is_empty() && name.len() <= 32 && !name.chars().any(char::is_control),
        "expected a local Wi-Fi name of 1 to 32 bytes"
    );
    Ok(name)
}

fn observe(expected: Option<&str>) -> anyhow::Result<ExitCode> {
    let start = std::sync::Barrier::new(4);
    let samples = thread::scope(|scope| {
        let workers = (0..4)
            .map(|_| {
                scope.spawn(|| {
                    start.wait();
                    (0..4)
                        .map(|_| {
                            let reading = cfw_platform::current_network_context()?;
                            classify(reading.as_ref(), expected)
                        })
                        .collect::<anyhow::Result<Vec<_>>>()
                })
            })
            .collect::<Vec<_>>();
        let mut all = Vec::new();
        for worker in workers {
            all.extend(
                worker
                    .join()
                    .map_err(|_| anyhow::anyhow!("observation worker panicked"))??,
            );
        }
        Ok::<_, anyhow::Error>(all)
    })?;
    anyhow::ensure!(samples.len() == 16, "incomplete observations");
    println!("samples=16 observations={samples:?}");
    if expected.is_none() {
        println!("Observation only. No Wi-Fi name was verified.");
        return Ok(ExitCode::SUCCESS);
    }
    if samples.contains(&Sample::Mismatch) {
        println!("MISMATCH");
        return Ok(ExitCode::FAILURE);
    }
    if !samples.iter().all(|s| *s == Sample::Matched) {
        println!("INCOMPLETE");
        return Ok(ExitCode::from(2));
    }
    println!("MATCH 16/16");
    Ok(ExitCode::SUCCESS)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preserve_spaces_case_and_unicode_without_comparing_unavailable_names() {
        let name = read_name(" 新网络 A \r\n".as_bytes()).unwrap();
        assert_eq!(name, " 新网络 A ");
        for invalid in ["", "\n", "bad\tname", "123456789012345678901234567890123"] {
            assert!(read_name(invalid.as_bytes()).is_err());
        }
        let mut link = NetworkContext {
            interface: "device".into(),
            kind: NetworkKind::Wifi,
            ssid: Some(name.clone()),
            ssid_issue: None,
            addresses: vec!["192.0.2.2".into()],
        };
        let verify = |link: &NetworkContext| classify(Some(link), Some(&name));
        assert_eq!(verify(&link).unwrap(), Sample::Matched);
        link.ssid = Some(" 新网络 a ".into());
        assert_eq!(verify(&link).unwrap(), Sample::Mismatch);
        link.ssid_issue = Some(WifiNameIssue::PermissionDenied);
        assert!(verify(&link).is_err());
        link.ssid = None;
        assert_eq!(verify(&link).unwrap(), Sample::PermissionDenied);
        link.ssid_issue = Some(WifiNameIssue::Unavailable("no current profile".into()));
        assert_eq!(verify(&link).unwrap(), Sample::Unavailable);
        link.kind = NetworkKind::Wired;
        link.ssid_issue = None;
        assert_eq!(verify(&link).unwrap(), Sample::Wired);
        assert_eq!(
            classify(None, Some(&name)).unwrap(),
            Sample::NoPhysicalNetwork
        );
    }
}
