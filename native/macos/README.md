# CFW native macOS network boundary

This directory contains the macOS 15+, Apple Silicon-only boundary for the
network-stack migration. The production Xcode graph links the pinned,
source-built libbox runtime into both native owners and fails closed if any
native product, identity, configuration, or Global Authority proof is absent.
Source and unsigned-build completion are not claims that the installed,
Developer ID-signed process graph has passed its physical data-plane gates.

## Layout

- `CFWSharedProtocol` owns bounded versioned DTOs, configuration identities,
  the Authority v1 codec, role-scoped XPC contracts, event queues, and the
  public code-signing requirements shared by Host and both native owners.
- `CFWGlobalAuthority` is the root-context, non-networking lease authority. It
  owns a descriptor-relative, root-owned hash-chained recovery journal, one
  machine-wide Proxy/Tunnel lease, liveness and fast-user-switch revocation,
  exact stop/Off reconciliation, and three role-specific Mach services. It
  never launches a core or reads arbitrary paths.
- `CFWPacketTransport` bridges the public `NEPacketTunnelFlow` methods to a
  bounded nonblocking `SOCK_DGRAM` socketpair. It never accesses private object
  fields or file descriptors through KVC.
- `CFWAppleNetwork` is the host-side `SystemExtensions` and
  `NETunnelProviderManager` adapter. It registers the embedded Global Authority
  daemon with `SMAppService`, prepares single-use Authority tickets/capabilities,
  and requires exact provider generation/digest readiness.
- `CFWNativeBridge` is the fixed C ABI consumed by Rust. Its production
  coordinator constructs the authenticated Host Authority client, signed
  ProxyAgent transport, Network Extension Host bridge, and host-only credential
  vault; secret-bearing runtime configuration crosses authenticated XPC only in
  bounded memory and has no App Group file-store production path.
- `CFWPacketTunnel` contains the `NEPacketTunnelProvider`. Its production
  factory is `LibboxPacketEngineFactory`; it redeems only a single-use opaque
  ticket over the Provider-specific Authority service before accepting
  configuration or credentials.
- `CFWProxyAgent` is a non-root `SMAppService.agent`. It authenticates the Host
  before exposing its bounded XPC API, binds a single-use Authority owner
  capability before libbox or SystemConfiguration mutation, and constructs
  `LibboxProxyEngineFactory` plus the transactional proxy owner.
- `CFWLibboxRuntime` and `CFWLibboxObjC` are the only native libbox adapters.
  The Xcode products link the source-built XCFramework and do not search for a
  downloaded or user-selected core.

Tunnel network settings bind the private-network bypass bit into the signed
configuration identity. When enabled, the provider excludes IPv4 loopback,
RFC1918 and link-local ranges plus IPv6 loopback, ULA and link-local ranges;
when disabled it publishes no such exclusions. DNS points only at
provider-owned virtual peers in reserved address space and captures the default
resolver domain. Release remains blocked until libbox is proven to service
those peers without an external resolver fallback.

The Xcode `CFWProxyAgent` product is a background-only, arm64 `.app`, suitable
for embedding as a signed user agent. `CFWProxyAgentCore` is the single static
module shared by that executable and its tests. The Host registration path uses
`SMAppService.agent`; provisioning, user approval where required, Developer ID
signing, and installed identity behavior remain release-pipeline and physical-
machine responsibilities. The unsigned validation build intentionally cannot
pass the production Team ID policy.

System proxy activation is transactional. The engine must first report a
validated `127.0.0.1` mixed-listener endpoint. ProxyAgent then captures only the
HTTP, HTTPS, SOCKS, PAC-enable, and auto-discovery-enable fields for each enabled
network service, persists a prepared ownership journal, applies all changes in
one authorized SCPreferences commit/apply cycle, verifies the result, and marks
the journal applied. Each transaction uses `AuthorizationCreate`,
`SCPreferencesCreateWithAuthorization`, and `AuthorizationFree` with destroyed
rights; failures are typed and are never projected as success. The journal
contains no credentials, PAC URL, scripts, or profile
content. Its complete, bounded canonical value is one authoritative Data
Protection Keychain item; it is not mirrored into App Group storage, avoiding a
cross-store commit window. Stop and crash recovery restore a field only when it
still equals this product's applied value; fields already restored are
idempotent, and external values are retained and reported as explicit ownership
conflicts. A prepared journal is also recoverable after a crash between
preference application and the final journal phase update.
Recovery republishes SCPreferences even when the persisted fields already equal
their originals, covering a prior commit-success/apply-failure window. The
journal is removed only after the effective primary-service proxy state matches
the expected restored state. A signed physical run must still prove unattended
recovery after Authorization Services rights expire; the current non-root
boundary is not evidence that crash or fast-user-switch cleanup can always
obtain a fresh right without interaction.

The Rust coordinator remains the single writer of product intent. Swift state
objects are observations/wire DTOs, not a second product state machine. The
root Global Authority is the single durable machine-wide arbiter; no App Group
`engine.lock` participates in production ownership. Host, ProxyAgent, and
Provider connect to separate role-scoped Mach services whose listener and
client both apply exact public code-signing requirements. The service also
revalidates the public process/effective-user/audit-session properties against
the live console user and current lease owner before exporting a peer.

The Host prepares a Proxy owner capability or Tunnel start ticket before any
data-plane mutation. ProxyAgent binds its capability; Provider redeems its
single-use ticket and receives bounded configuration and ephemeral secrets only
in memory. Each owner must attest exact readiness, maintain the Authority
heartbeat/event channel, and stop on revocation or disconnection. Cooperative
stop is ordered as Authority `beginStop`, owner teardown and stopped
attestation, Host observation of the OS-facing Off boundary, then Authority
`completeStop`. Failures remain Stopping or Quarantined rather than fabricating
Off or transferring the lease. An owner whose libbox instance cannot be closed
(libbox closes an instance once) reports that, never attests stopped, and ends
its process so the kernel releases what the close left open. A close that has
not returned within `EngineStopBudget.libboxClose`, and a start still inside
libbox `EngineStartBudget.interruptLimit` after its deadline fired, count the
same; the thread stays inside libbox until the process ends. The ProxyAgent
ends only after it has restored the System Proxy settings it owns, retrying
that restore at each later stop and after each granted network preferences
authorization while it fails, and no sooner than 11 seconds after it started,
so launchd's restart throttle never holds its successor. The tunnel extension
ends once it answered the stop Network Extension asks for after the failure,
or 2 seconds after the failure when none comes, and refuses every start in
that process until then. Network Extension asks for that stop only after it
received the report; a failure inside a stop it already asked for is reported
with that stop's answer, the last message before the process ends. Without a
stopped attestation the Authority quarantines the stop once its deadline
passes. Once the owner's process, recorded by pid and start time when it
bound, provably ended, the quarantine becomes the Recovering state a restart
would rebuild from the quarantine's own journal record, and the Host's
`reconcileOff` proves Off. For a System Proxy lease only a Host of the former
owner's user can, since only that user's ProxyAgent can restore the settings
it applied; an Authority restart does not keep that requirement. Any other
quarantine stays until the Authority restarts. A stop the Host retries after the
ProxyAgent ended reaches a successor with no record of it; the Host then leaves
the outcome to Authority completion, which succeeds only if the ended owner had
attested stopped, or, once the Authority recovered, to the Off reconciliation
at that stop's generation. After an Authority restart a Host of whichever user
is at the console can reconcile Off, while settings the former owner's
ProxyAgent left can still select its closed listener until that user approves
the restoration prompt, or an administrator clears them. Another user's System
Proxy start takes such settings over and gives them back when it stops. The
restart keeps no lease, so that reconciliation proves only its own user's
ProxyAgent and the tunnel Off: after a restart of the Authority alone, a former
owner's ProxyAgent that could not close its engine can still hold its listener
while another user's start runs, until that agent restored its settings and
ended.

Each macOS user's app has its own installation, its Keychain lineage. Any
installation starts from a proven Off: the replay cursor follows the last
start the Authority admitted, and a start of the cursor's own installation
needs a newer epoch and generation (`requirePrepareAdmissible`). The genesis
Off record names the first installation that asked to start and binds
nothing. Once another installation started, the Authority keeps no earlier
installation's generations; that installation's Keychain counter keeps its
own increasing. A journal file names one installation, which is all an
Authority of an earlier build reads, so the store begins the next generation
for another installation's start with an Off checkpoint in its name, at the
Off's revision, followed by its prepare; the reader itself still quarantines
an installation change inside one file. An Authority of an earlier build
reads such a journal and admits only the installation its last record names,
as it admitted only the first one before. The checkpoint carries the start's
epoch and generation, so a crash before the prepare commits leaves a cursor
naming a start that never committed; the Host reserves a fresh generation for
every start, so that installation's next start is newer anyway. The Authority
checks a prepare's revision, state and cursor before it touches a ticket, a
secret or the genesis record, so a start that lost the race for the revision
is stale, not a secret lifecycle violation. While another user's lease is
held, a Host's System Proxy or Local Proxy start fails before it sends its
prepare, yet the Host keeps a failed-start Off proof for it, which reports
cleanup unproven until the network is Off; a later stop of that mode proves
it. A Tunnel start fails earlier, at its VPN authorization, with the lease
conflict, and keeps nothing. Service maintenance counts only this user's
ProxyAgent: another logged-in user's agent neither keeps this user's agent
from registering nor leaves the inventory unproven. A failed Tunnel start's
preference compensation leaves the VPN configuration, which every user's app
shares, to another installation's later start: once the Authority passed the
generation, which a Host observes only while no other user's lease is held,
and the configuration holds another installation's descriptor, its receipt is
cleared without restoring anything. Its stop reaches the connection
only while the configuration still holds its own descriptor, so a session of
another installation's later start keeps running.

A ProxyAgent whose stopped attestation the Authority refused asks, read-only,
about its own lease (`ownerLeaseStatus`), once and within
`AuthorityV1Limits.ownerLeaseStatusTimeoutMilliseconds`, over the connection
its bind already negotiated, inside the Host's wait for the stop reply; an
Authority of an earlier build fails the question, which counts as no answer.
The peer policy admits a ProxyAgent of the console user without a lease only
to connect, to negotiate the protocol, which tells nothing of the lease, and
to ask this (`ProxyAgentLeaseRequirement`); every other call needs a lease its
user owns.
The Authority answers only for a lease whose owner is the connection's
authenticated user, and answers not ready, never absent, until it has read its
journal. Only an absent lease ends the stop locally as
Off; a quarantined one makes the agent end after its reply, which lets the
Authority release it. A Host stop whose generation the Authority's replay
cursor passed ends once that stop's own owner is stable Off, without
reconciliation: the cursor advances only through a start begun from a proven
Off, its prepare or, after a crash before that, its Off checkpoint. A cursor
of another installation counts as passed too, since it moved only through
such a start as well, while an earlier cursor, or a lease
of the stop's generation still in view, proves nothing. Another user's lease
answers the Host's snapshot with a lease conflict, which status reports as
busy.

Before the Host orders a System Proxy stop the user asked for at the
Authority, the ProxyAgent restores the session's settings while its engine
still runs (`restoreSettingsBeforeStop`). A restore that cannot reach
SCPreferences fails the stop before any Authority transition, with System
Proxy still running; a settings conflict the user caused lets the stop go ahead
and report it, as before. Once the settings are restored, an ordering failure
stops the owner locally, as a failed start's rollback does, and the stop stays
pending for the Authority barrier. Only a ProxyAgent the build inspection
proves to be this app's build is asked: one of an earlier build, or one whose
build cannot be told, stops as it did. A failed start's rollback and a
revocation's stop restore once the Authority ordered the stop, and stop the
engine even when the restore fails. Once granted rights restore the settings
of a session whose bound owner still holds its lease, one whose engine failed
or whose stop failed for want of them, the agent attests that session's stop
before it answers the rights request, so the Host's Off that follows finds the
lease stopping and completes it.

Configuration checks and profile probes each run on their own thread
(`LibboxBoundedCall`), never on the XPC connection's queue. The ProxyAgent
replies with a retryable timeout `ProxyAgentCallBudget.configurationCheckReply`
after a check arrived, and `profileProbeReplyAllowance` past a probe's own
timeout, in awake time; the call keeps running and keeps the next check or
probe out until it returns; one that returned frees its slot before its
reply. A call still inside libbox `abandonAfterReply` after its reply, or a
check or probe whose instance libbox could not close, retires the agent: it
refuses checks, probes and starts, lets a running session stop as usual, and
ends once it owns no start and no bound owner context. A spent agent refuses
checks and probes too. An agent that ends (`ProxyAgentProcessExit`) waits for
its minimum lifetime, then until every request it received has its reply
handed to XPC, at most `ProxyAgentRequestBudget.authorizationReply`, the
Host's longest wait, and then for a send barrier on every connection.

The loopback controller capability belongs to one Host process. After a Host
crash or replacement, startup never adopts a still-active native owner: it
validates the durable lineage, orders the exact owner stop, independently
queries the native boundary for global Off, and only then reports Off. A later
user start allocates a fresh generation and capability. This avoids both
persisting the controller token and presenting an Active runtime that the new
Host cannot authenticate to.

On daemon restart, the hash-chained root journal restores only the immutable
lineage/revision cursor and enters Recovering. It never reconstructs a ticket,
capability, configuration, credential, or executable lease. The Host registers
ProxyAgent so its persisted SystemConfiguration ownership recovery can run,
observes both native owners and public Network Extension state, then uses an
exact compare-and-swap `reconcileOff` request. Ambiguous, truncated, reordered,
rolled-back, or identity-mismatched recovery is quarantined.

Every start attempt must use a newer generation. A provider crash therefore
does not authorize an OS restart with the saved descriptor: the Rust
coordinator must observe the failure, persist the next generation, and start
again. The Authority journal currently has fixed 4,096-record and 32 MiB limits
without compaction; a crash-safe bounded compaction/checkpoint design or an
enforced non-exhaustion lifetime contract remains a release requirement.

Canceling an installation wait is distinct from stopping a tunnel. Apple does
not expose a public API for withdrawing a submitted System Extension activation
request, so `cancelTunnelInstallationWait` only detaches the local continuation
and suppresses stale approval/completion callbacks. The request remains
identity-bound until its delegate terminal callback, and runtime
`stopTunnel(expectedConfiguration:)` continues to reject a missing or
generation-mismatched manager as stale. The coordinator must reconcile the
eventual OS installation state instead of reporting that approval was revoked.

The generated Xcode project builds the provider implementation as the
`CFWPacketTunnel` static module and links it into the
`CFWPacketTunnelExtension` System Extension target. Its distribution wrapper is
named `com.bill.clashformac.packet-tunnel.systemextension`, exactly matching
the target's bundle identifier as required by System Extension registration,
while `CFBundleExecutable` remains the explicit `CFWPacketTunnel` Mach-O name.
This keeps one provider implementation while allowing its pure lifecycle
controller to be unit tested outside a Network Extension process; the
Info.plist names `CFWPacketTunnel.PacketTunnelProvider` explicitly.

Tunnel descriptors carry explicit IPv6 and MTU options. IPv4 uses the RFC 2544
benchmarking subnet `198.18.64.1/30` with peer/DNS `198.18.64.2`; IPv6 uses the
RFC 5180 benchmarking subnet `2001:2:0:64::1/126` with peer/DNS
`2001:2:0:64::2`. These addresses are intentionally outside the LAN bypass
prefixes. Disabling IPv6 removes both the IPv6 default route and IPv6 resolver
from Network Extension settings.

The descriptor-only manager contract also requires VPN On Demand to be disabled
with no non-empty rules. An inherited enabled/rule-bearing manager is rejected
before any preference write because rule contents are outside the non-secret WAL.
Every create/restore explicitly clears On Demand and verifies the full bounded
manager state after reloading preferences.

## Build and test

Fast, unsigned validation:

```sh
./scripts/run_release_ci_gate.sh prepare-cargo-workspace-inputs
./scripts/run_release_ci_gate.sh bootstrap-policy-tools
./scripts/run_release_ci_gate.sh bootstrap-release-toolchain
./scripts/run_release_ci_gate.sh swift-package-test
```

The preparation gates are idempotent after their exact pinned inputs have been
sealed. They must run before any validation gate so Rust and policy-tool
execution cannot inherit an ambient Cargo source or configuration.

Validate the tracked Xcode project against the pinned XcodeGen build, then
build the four immutable native products in a candidate-specific directory:

```sh
./scripts/run_release_ci_gate.sh verify-xcode-project
./scripts/run_release_ci_gate.sh build-script-boundary

export CFW_BUILD_NUMBER=40000
export CFW_NATIVE_PRODUCTS_OUTPUT="$PWD/target/candidates/0.5.0/native-validation/40000/native-products"
./scripts/run_release_ci_gate.sh build-native-products-unsigned
./scripts/run_release_ci_gate.sh xcode-unsigned-test
```

Automatic Swift-to-Objective-C header installation is disabled for every native
target (`SWIFT_INSTALL_OBJC_HEADER=NO`). Internal modules communicate through
Swift/XPC, while the reviewed `Headers/CFWNativeBridge.h` C ABI is declared as a
public header on the `CFWNativeBridge` framework and installed by its Xcode
Public Headers build phase. User Script Sandboxing remains enabled for every
target; there is no static-library exception. `verify_xcode_project.sh`
regenerates the project with the pinned XcodeGen toolchain and compares it with
the tracked project, while `verify_native_product_graph.py` rejects a generated
Swift Objective-C header-copy phase and requires the explicit header boundary.

Signed activation additionally requires matching Developer ID provisioning for
`com.bill.clashformac`, `com.bill.clashformac.packet-tunnel`, the System
Extension/Network Extension capabilities, `com.bill.clashformac.proxy-agent`,
the Host, and the shared App Group/Keychain groups. It also requires installation
approval and the exact role-scoped XPC identities on a physical machine. Never
add a development entitlement or unsigned-identity fallback.

The Packet Tunnel App Group entitlement is required to look up its sandboxed
Provider-to-LaunchDaemon Mach service. Provider production code does not resolve
that shared container: libbox uses the System Extension's own Application Support
container, and the release boundary forbids construction of an App Group runtime
configuration store. The entitlement does not make the logged-in app and root
system extension resolve the same filesystem container. The Packet Tunnel target
intentionally has no user Keychain access-group entitlement.

Apple references:

- [Network Extensions entitlement](https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.developer.networking.networkextension)
- [TN3134: Network Extension provider deployment](https://developer.apple.com/documentation/technotes/tn3134-network-extension-provider-deployment)
- [Network Extension Provider Packaging](https://developer.apple.com/forums/thread/800887)
- [Installing system extensions and drivers](https://developer.apple.com/documentation/systemextensions/installing-system-extensions-and-drivers)

## libbox composition and remaining evidence

`scripts/dependency_pins.env` pins sing-box `SING_BOX_VERSION` at commit
`SING_BOX_COMMIT`, Go `GO_VERSION`, and gomobile `GOMOBILE_VERSION` at commit
`GOMOBILE_COMMIT`; this document names those keys, never their values. The
materialization step applies six digest-pinned patches in a
fixed order, each at the path and digest its `SING_BOX_*_PATCH_PATH` and
`SING_BOX_*_PATCH_SHA256` pins name:

1. The security dependencies patch (`SING_BOX_SECURITY_PATCH_PATH`) updates the
   pinned Go module graph, including go-chi `v5.3.2`, `x/crypto v0.57.0`,
   `x/mod v0.41.0`, `x/net v0.60.0`, `x/sync v0.23.0`, `x/sys v0.48.0`,
   `x/term v0.46.0`, `x/text v0.42.0`, `x/tools v0.50.0`, gRPC `v1.83.2`, and
   their exact coupled requirements, and raises the module's Go directive. The `x/mod`
   refresh keeps the module-level `GO-2026-6179` and `GO-2026-6180` findings
   absent without an ignore. The `x/crypto` refresh fixes `GO-2026-6354` and
   `GO-2026-6355`; `x/crypto v0.57.0` requires Go `1.26.0` or later. The
   2026-10-08 Go security release and `x/net v0.60.0` fix that day's standard
   library and `x/net` advisories.
2. The raw-packet patch (`SING_BOX_RAW_PACKET_PATCH_PATH`) adds the explicit Darwin raw-packet
   contract. It accepts only a connected `AF_UNIX/SOCK_DGRAM` descriptor,
   validates MTU/routing/GSO constraints, transfers descriptor ownership, and
   presents headerless IP datagrams to sing-tun.
3. The DNS failover patch (`SING_BOX_DNS_FAILOVER_PATCH_PATH`) implements the bounded primary/fallback
   resolver contract required by the closed product projection.
4. The endpoint-conflict patch (`SING_BOX_ENDPOINT_CONFLICT_PATCH_PATH`) reports only exact mixed-listener
   and controller `EADDRINUSE` failures as structured conflicts while preserving
   ordinary startup and cleanup failures. On macOS it marks loopback TCP
   listeners with `SO_REUSESHAREUID`, so connections a root-owned tunnel engine
   leaves behind do not keep the port from the user's proxy agent, and it
   refuses `reuse_addr` on a loopback listener before binding; a live listener
   still holds its port exclusively.
5. The profile-probe patch (`SING_BOX_PROFILE_PROBE_PATCH_PATH`) adds bounded, isolated profile
   probes that originate application requests only: no inbounds, controller,
   system interface, routing policy, persistent cache, or background URL tests,
   and the probe instance is closed once before it replies, its close failure
   reported even after a failed start: the probe starts it with the
   endpoint-conflict patch's `StartWithExternalCleanup`, which leaves a failed
   start's close to the caller. It adds `CheckConfigClosingInstance`, which
   checks a configuration as `CheckConfig` does but reports a failed close of
   the instance it built apart from a rejection, which `CheckConfig` drops; the
   platform stub's interface monitor, which a check never starts, closes
   without error. A check's or probe's close that panics fails that close
   instead of ending the process, and prints the panic as `Box.Start` does. It also makes ordered failover follow the declared member order and
   commits a group's per-flow member selection only when the TUN admits that
   flow.
6. The SOCKS lifecycle patch (`SING_BOX_SOCKS_LIFECYCLE_PATCH_PATH`) keeps the upstream SOCKS protocol
   implementation while giving each setup attempt its own cancellation scope;
   a dial context owns the handshake, not the lifetime of an established
   connection. It also carries the isolated build-workspace step that applies
   the source-bound `sing` packet-address correction without changing the
   original source or the checksum-verified module cache.

`LibboxPacketEngineFactory` and `LibboxProxyEngineFactory` now construct
`SourceBuiltLibboxRuntimeFactory`; `project.yml` links the same source-built
XCFramework into ProxyAgent and Packet Tunnel. The build records upstream and
patched module digests, combined patch digest, module verification, security
scan, build tags, tool identities, XCFramework tree hash, and the native
product manifests. The sing-box Apple client gitlink is reference material
only; its private packet-flow access is not copied.

The public packet contract has deterministic unit/integration coverage and can
be built into an unsigned arm64 Release graph. It is not yet a physical data-
plane verdict. Release still requires the exact signed and installed candidate
to prove IPv4/IPv6 TCP, UDP/QUIC, DNS, route/bypass, cancellation, backpressure,
stop/recovery, weak-network, throughput, resource, switch, and soak gates. If
those gates fail, there is no private-API, downloaded-core, root-helper, or
alternate-engine fallback.

## Evidence levels

- Source/unit: production composition, protocol bounds, state transitions,
  recovery rules, and error paths are inspected and tested without installed
  Apple identities.
- Unsigned candidate: Xcode and Tauri prove arm64 Release compilation,
  link/bundle layout, native-product manifests, and version/build bindings. It
  is intentionally non-runnable as a production identity graph.
- Signed-installed: the unchanged candidate must prove Developer ID identities,
  provisioning, entitlements, registration/approval, nested signatures,
  notarization, staple, and Gatekeeper with assessments enabled.
- Physical data plane: clean Apple Silicon runs on macOS 15 and current macOS
  must prove traffic, lifecycle, fast-user switching, crash/reboot recovery,
  performance, resource, and soak requirements.
- Publication: legal review, corresponding source, notices, SBOMs, signatures,
  hashes, and public URL verification are separate final gates. A local signed
  app is not publication proof.
