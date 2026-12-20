# Clash for Mac and Clash for Windows (`cfw-rs`)

The 0.6.0 development branch contains two [native desktop clients](native/desktop/README.md).
Clash for Mac targets Apple Silicon on macOS 15 and newer. Clash for Windows
targets x64 Windows and uses WinUI 3. Both link the same Rust application
library. Neither development host is a signed release.
Android and iOS are not application targets. An iOS device may be used as an
independent physical-validation peer when its harness and evidence are bound
separately; that does not add an iOS product or compatibility surface.
The isolated [`tools/physical-transport-peer-ios`](tools/physical-transport-peer-ios/README.md)
project is test infrastructure only. Its signed arm64 app, hash-selected
physical iPhone lifecycle, dynamic RFC1918 endpoint, three TCP/EOF server
receipts, and exact uninstall proof are now the active `lan-bypass` support
source for Packet evidence; this does not place iOS code in the release bundle.
The target data plane is a source-built sing-box/libbox engine behind Apple
Network Extension APIs. The retired root-helper, mihomo, clash-rs, downloaded
core, Clash REST/WebSocket, custom-script, and PAC execution paths are not
release fallbacks.

## Architecture

The [0.5.x Windows parity matrix](docs/planning/cfw-0.5.0.md) documents
the preceding desktop. The SwiftUI and WinUI 3 clients use a typed native
command dispatcher and share engine ownership, IPC authorization, profiles,
traffic history, diagnostics and update policy.

```text
SwiftUI / WinUI 3
  -> cfw_desktop (static Rust library)
  -> cfw-application::EngineModeCoordinator
     -> Windows: protected runtime -> authority service and engine host
     -> System Proxy: signed user ProxyAgent -> libbox mixed inbound
     -> Tunnel: Host Bridge -> NETunnelProviderManager
                            -> Packet Tunnel System Extension -> libbox
```

- `cfw-engine-api` owns versioned engine types and native boundary messages.
- `cfw-singbox-config` validates a typed app-owned profile schema using safe
  sing-box outbound field shapes and creates deterministic native projections.
- `cfw-application` serializes all mode transitions. Proxy and Tunnel always
  transition through Off and never fall back to the retired engine.
- `cfw-apple-network` is the Rust-facing Apple adapter boundary.
- `native/macos` contains the Swift 6 Host Bridge, signed user ProxyAgent,
  Packet Tunnel System Extension, shared protocol, and bounded public
  `NEPacketTunnelFlow` packet pump.

System Proxy and Tunnel can be enabled independently or together. Combined mode
uses one Packet Tunnel engine with a loopback mixed listener and NetworkExtension
proxy settings. A mode is active only when the
observed runtime identity, generation, configuration digest, and readiness all
match the requested projection.

The profile validator accepts 1 to 1,154 uniquely tagged outbounds, including
direct and block, with separate limits of 1,024 proxy nodes, 128 policy groups
and 32,768 group memberships in total. Supported proxy types include
SOCKS5, Shadowsocks, VMess, VLESS (including Reality), Trojan, Hysteria2,
AnyTLS and TUIC v5. Ordered domain, IP,
process, port, network, country and site-category (GEOSITE) rules can route to
declared tags. Country and site-category rules use app-owned sing-box rule-set
downloads, at most 256 distinct datasets per profile. Settings › Engine ›
Mainland China direct adds, in Rule mode, direct routes for mainland China
destinations after a profile's own rules when the selected route is a proxy,
and, for a profile without its own DNS policy, encrypted DNS in mainland China
for mainland names; it is off by default. Settings › Engine › DNS leak
protection refuses, in TUN Mode, every connection to port 853 (DNS over TLS and
DNS over QUIC), so no resolver an app carries itself passes names around the
core's DNS; it is off by default. Settings › Engine › TCP concurrency makes the
core dial the addresses of a name at once, instead of one after another, when
it connects to a proxy server or a direct destination itself; it is on by
default. Persistent JSON contains canonical credential references,
never passwords, UUID values, private keys, or other secrets. TUIC keeps its
UUID and password in two independently typed references. Projection emits only
empty credential placeholders and closed injection slots. DNS outside the
typed `dns` policy, other services, remote resources inside profiles, scripts,
executable paths, raw credentials, and unknown fields are rejected. Subscription import is a
boundary conversion into that schema: typed profile JSON passes through;
restricted upstream sing-box `outbounds` JSON, Clash Meta YAML `proxies`
lists, Shadowsocks SIP008 JSON, and node-URI bundles (`ss://`, `vmess://`,
`vless://`, `trojan://`, `hysteria2://`, `anytls://`, `tuic://`) are converted with bounded parsers
whose secrets go straight to the credential vault, never into the stored
profile. VMess accepts both the traditional base64-JSON form and the
URL-shaped AEAD form without `alterId`. VMess/VLESS packet encoding and the closed HTTP/H2, WebSocket, gRPC,
HTTPUpgrade, and V2Ray QUIC transport shapes are preserved. Mihomo HTTP
imports preserve a closed method/path/Host subset and reject nondeterministic
multi-path or arbitrary custom-header semantics. Hysteria2 accepts canonical,
non-overlapping multi-port sets and a 5–3600-second hop interval, fixed or
randomized up to a maximum (a Mihomo or URI range such as `15-30`, or sing-box
`hop_interval_max`), from its official URI, Mihomo YAML, or sing-box JSON. It
also takes gecko obfuscation with optional packet-size bounds and a BBR
profile, which cannot be combined with an upload rate because that selects
Brutal. The server certificate must be ECDSA or RSA: the Chrome QUIC hello
offers no Ed25519 signature. A link's `pinSHA256`, like a Clash `fingerprint`,
pins the SHA-256 of the server certificate's DER encoding; the pin keeps the
name and validity checks, and a link's `insecure=1`, a Clash node's
`skip-cert-verify: true` or a sing-box node's `tls.insecure: true` is accepted
only beside it.
The node's TLS server name (a link's `sni`, Clash `servername` or `sni`, or
else the server address) must be in the certificate's subjectAltName, so a
node whose certificate has only a Common Name imports but fails to connect. VLESS Vision rejects V2Ray
transport streams and accepts only omitted or XUDP packet encoding. XHTTP and
unknown transport semantics fail closed. Hysteria2 and TUIC use QUIC TLS and
reject uTLS and Reality; AnyTLS uses the standard TLS path and may use the
schema's uTLS and Reality options. Reality requires an enabled uTLS
fingerprint (Clash `client-fingerprint`, URI `fp`, or sing-box `tls.utls`)
because sing-box runs Reality only over uTLS; a node without one fails at
import, and the app never picks one for it. A Clash document's top-level
`global-client-fingerprint` applies, as in Mihomo before v1.19.27, to TLS
VMess, VLESS, Trojan and AnyTLS nodes whose own `client-fingerprint` is
absent or empty; a node's `client-fingerprint: none` keeps standard TLS. A Reality node may opt in to the
post-quantum X25519MLKEM768 key share that newer Reality servers require
(`reality-opts.support-x25519mlkem768` or `tls.reality.support_x25519mlkem768`),
which needs the `chrome` fingerprint. Every enabled remote TLS transport and authenticated DoH
projection has a product-owned TLS 1.2 minimum that profiles cannot lower;
normal negotiation prefers TLS 1.3, and QUIC always requires TLS 1.3. TUIC also
projects 0-RTT as explicitly disabled. Subscription and update clients are
HTTPS-only and use the same single TLS 1.2-or-newer negotiation policy without
retry-based protocol fallback. Subscription downloads explicitly request
identity encoding and reject compressed responses they cannot safely decode.
Shadowsocks 2022 imports require SIP002 plain percent-encoded userinfo and
validate every standard-base64 PSK in a single- or multi-user key chain against
the selected method before any credential reaches the vault batch.
Credential entry
queries only missing references and submits them as one bounded, zeroized
batch to the immutable shared-Keychain vault. Existing UUIDs are not
re-prompted; same-value retries are idempotent across profile audiences and
rotation requires a new UUID plus a profile update. Two-phase, revision-bound garbage collection removes
only entries absent from every selected or staged managed profile. Signed
entitlement and physical runtime proof remain release gates, so current source
must not yet claim a credential-bearing data plane can start in a release
build.

## Current implementation boundary

The repository fails closed while the native data plane is being completed.
System Proxy and TUN use the normal network switches. They validate the selected
profile, credentials, native permissions and runtime ownership when starting;
missing retirement markers and retained legacy configuration or cache files do
not disable networking. Startup failures remain visible beside the controls.
An enabled external system proxy is a real conflict and is rejected before any
proxy preference is written. A running or launchable old CFM helper also requires
attention; unrelated applications are not terminated or reconfigured.

Legacy maintenance is a separate, explicit Settings action. The legacy privileged
TUN path cannot start a core; its one-release tombstone exists only to unregister
the old service. Normal startup never runs it or deletes legacy data. Unfinished
network transactions still require explicit recovery, and corrupted journals
remain errors. Optional one-way retirement retains its ownership, confirmation,
DNS review and recovery checks. Editing modern preferences does not require
retirement and later maintenance preserves those edits.

The Swift Network Extension foundation and packet-pump tests are present, but a
release is blocked until all of the following are proven:

- authenticated global-context XPC replaces the invalid user App Group file,
  Data Protection Keychain cursor, and cross-context file-lock assumptions;
- the host and ProxyAgent share a dedicated credential Keychain access group;
  Tunnel secrets cross authenticated Host XPC only in memory for authority-side
  injection, and no secret enters an App Group, journal, log, or public digest;
- missing-only provisioning, presence queries, in-memory injection, and
  revision-bound garbage collection pass under the installed signed identities;
- the pinned libbox source exposes a supported packet contract compatible with
  the public packet pump;
- the libbox adapter replaces the explicit `libboxNotLinked` failure in both
  ProxyAgent and Packet Tunnel targets;
- Developer ID identity, Network Extension provisioning, System Extension
  approval, signing, notarization, staple, and Gatekeeper checks pass on clean
  macOS 15 and current macOS Apple Silicon machines;
- real IPv4, IPv6, UDP/QUIC, DNS, route, weak-network recovery, throughput,
  resource, and soak gates pass.

Engine DNS projection does not use the host resolver. In both System Proxy and
Tunnel, numeric direct bootstrap servers are referenced only while resolving a
domain-named proxy endpoint. Every ordinary engine query and route-level
destination lookup uses certificate-verified DoH detoured through the selected
outbound; Tunnel additionally hijacks packet-flow port 53 into that same
authenticated path, and refuses port 853 (DNS over TLS and DNS over QUIC)
while DNS leak protection is on. While WebRTC leak protection is on, Tunnel
also refuses the STUN it captures outside Direct mode, so a page cannot ask a
STUN server through it for an address of this Mac. Settings › Engine › WebRTC
leak protection lists what it does not cover, such as a packet sent outside
the tunnel's route coverage. While Mainland China direct applies, mainland
names in Rule mode instead use DoH in mainland China dialled directly, as
Settings › Engine describes. This is acyclic because authenticated DoH endpoints are
numeric and the selected outbound's own domain endpoint has an explicit direct
bootstrap pair. The pinned source patch gives both roles one bounded fallback
for rejected responses or transport errors. Each resolver is attempted at most
once, cancellation never triggers fallback, and two failures preserve both
causes. A source-built libbox carrying that patch and physical capture proof
remain release blockers; the pinned upstream sing-box release without the patch
must not be described as providing this failover.

There is no private-API or old-helper fallback if one of these gates fails.

## Pinned toolchain and dependencies

[`scripts/dependency_pins.env`](./scripts/dependency_pins.env) is the
authoritative store of pinned release input values, and documentation names pin
keys instead of repeating values;
[`scripts/pinned_build_inputs.json`](./scripts/pinned_build_inputs.json)
declares each pin's format and the checks that bind it. The few verified copies
that remain are listed in [`docs/supply-chain.md`](./docs/supply-chain.md).
Important pins:

- Rust `RUST_VERSION`
- Node.js `NODE_VERSION`
- Go `GO_VERSION`
- SagerNet gomobile `GOMOBILE_VERSION`
- cargo-deny `CARGO_DENY_VERSION`
- sing-box/libbox `SING_BOX_VERSION` at `SING_BOX_COMMIT`
- Apple provider reference at `SING_BOX_APPLE_REFERENCE_COMMIT`

The Apple provider repository is semantic reference material only. In
particular, code that obtains a packet-flow file descriptor through KVC is not
used.

## Development

Every change follows the standards in
[`docs/engineering-standards.md`](./docs/engineering-standards.md): fail-fast
error handling, no silent fallbacks, zero warnings, and CI-parity verification
before delivery.

On macOS 15+ Apple Silicon:

```sh
./scripts/assert_apple_silicon.sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-targets --all-features

bash native/desktop/tests/verify-macos.sh
bash native/desktop/build-macos.sh
cd native/macos
swift test -Xswiftc -warnings-as-errors
```

On Windows use an x64 Developer PowerShell with the Windows SDK, Python
and the pinned Rust toolchain.

```powershell
./native/desktop/build-windows.ps1
```

See [native desktop development](native/desktop/README.md) for service
requirements, validation boundaries and remaining packaging work.

## Source-built libbox

Tool acquisition and module-cache preparation are explicit networked steps.
The actual libbox build is offline and accepts only the materialized source
whose upstream commit, dependency-security patch, public packet-flow adapter
patch, DNS-failover patch, structured endpoint-conflict patch, and combined
source diff all match their pins:

```sh
./scripts/run_release_ci_gate.sh prepare-cargo-workspace-inputs
./scripts/run_release_ci_gate.sh bootstrap-policy-tools
./scripts/run_release_ci_gate.sh bootstrap-release-toolchain
./scripts/run_release_ci_gate.sh fetch-libbox-upstream \
  /absolute/path/to/clean-upstream-sing-box
./scripts/run_release_ci_gate.sh materialize-libbox-source \
  /absolute/path/to/clean-upstream-sing-box \
  /absolute/path/to/patched-sing-box
./scripts/run_release_ci_gate.sh prepare-libbox-modules \
  /absolute/path/to/patched-sing-box
./scripts/run_release_ci_gate.sh libbox-vulnerability-scan \
  /absolute/path/to/patched-sing-box
./scripts/run_release_ci_gate.sh build-libbox \
  /absolute/path/to/patched-sing-box
```

The build refuses a different commit, any diff beyond the exact four-patch
series, a wrong Go/gomobile toolchain, changed module files, existing output,
or missing offline module cache. It records a path-independent SHA-256 tree
manifest for the produced XCFramework. See
[`docs/supply-chain.md`](./docs/supply-chain.md).

## License

Copyright (C) 2026 bill.

This project is licensed under the GNU General Public License, version 3 or (at
your option) any later version. See [`LICENSE`](./LICENSE). Distributions must
provide the complete corresponding source and the required license and
modification notices. Reference-only third-party artifacts retain their own
terms and are identified beside the material; see
[`reverse/cfw-0.20.39-arm64/THIRD_PARTY_NOTICES.md`][reference-notice].

[reference-notice]: ./reverse/cfw-0.20.39-arm64/THIRD_PARTY_NOTICES.md
