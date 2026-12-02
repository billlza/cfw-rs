# Windows engine child ownership

This crate owns one `cfw-engine-host.exe` and its private control pipes. The
worker uses the same pinned sing-box source and six patches as CFM 0.5.0.
`scripts/windows_engine.py` creates a separate build tree containing those
unchanged source bytes plus `native/windows/engine-host`; it preserves and
verifies the original GA tree independently.

The Windows build tree also applies one narrowly checked test-only overlay.
The DNS rcode fixture waits for its TXT reply and A/AAAA reuse-probe response
writes before test teardown can close the transport. All write failures and
rcode/fallback assertions remain failures, with the original deadline. The
overlay cannot change production files; its before/after hashes are recorded
separately. The original GA tree and six patch pins remain unchanged. Native CI
also repeats the corrected fixture 200 times and retains the full event log.

The component starts local, SystemProxy, Tunnel and combined data planes;
SystemProxy settings require the separate durable owner described below, and a
run with a tunnel feeds the engine from SYSTEM's own adapter as described under
Tunnel. A combined run has both, as described under Combined mode. A stopped
child is not proof of `NativeEngineStatus::Off`. The full Windows feature/UI
target remains in `docs/planning/cfw-0.5.0.md`.

## Configuration and identity

- `ResolvedProjection` accepts the opaque shared `ProjectedConfig`, validates exact
  typed credential coverage and empty injection slots, and keeps the original
  projection digest. Resolved secret bytes are never hashed into public identity.
  The caller must first resolve material for the projection's exact audience
  under its lifecycle guard. This component does not grant vault authorization.
  All four modes can be checked. `PreparedConfig` separately admits local,
  SystemProxy, packet-fed Tunnel and combined data planes, so a checked
  projection is not a start capability. A local projection cannot become
  SystemProxy ownership.
  Optional LAN sharing remains a separate observed listener. Only the
  `cfw-system-proxy` inbound supplies the current-user OS proxy endpoint;
  `cfw-lan-proxy` cannot replace it or cause an otherwise valid shared
  projection to be rejected. Shared LAN validation and its source allowlist
  remain unchanged.
- Credential strings in the Rust document and serialized buffers are zeroized
  when dropped. Serialization reserves its bounded buffer once. Go runtime
  copies remain in the child until it exits; this is not a promise that all Go
  allocator copies are explicitly erased.
- `VerifiedExecutable` needs a digest from a trusted installation descriptor,
  never an untrusted adjacent receipt. It verifies the x64 PE and content hash
  and retains non-replaceable file/ancestor handles. Publisher signing and
  installation policy remain outside this component.
- The runtime directory must have an existing parent. Its path is retained and
  its leaf uses the shared current-user/SYSTEM private storage ACL. Config and
  credentials are not written to that directory; projected routing caches may
  be written there by the engine.

## Lifecycle

`CheckedStartConfiguration` accepts the existing shared `EngineStartRequest`
instead of creating a second configuration schema. It verifies canonical bytes,
content and schema-7 identity digests, request context, mode/options and exact
credential-slot placeholders. The digest calculation is shared with the Rust
projection producer; existing identity fields and Mac wire schemas are unchanged.
Proxy preparation additionally checks the app-owned loopback controller, distinct
mixed/LAN roles and the shared LAN source policy. A checked tunnel candidate
cannot become UserAgent proxy ownership; Tunnel preparation admits exactly one
gVisor `cfw-tunnel` inbound fed by an inherited endpoint, without auto_route,
and requires `route.auto_detect_interface` so the engine's own sockets stay on
the physical interface. A combined candidate additionally has exactly one
`cfw-system-proxy` listener, on 127.0.0.1 and on the port its digest-bound
network options name; a plain Tunnel candidate has none.

The template contains the original process's controller key, so a receiver keeps
those bytes rather than reprojecting with a different key. Owned template and
resolved buffers are erased on drop. `UserAgentPlan::from_start_request` binds
the request to the exact lease root and both digests before any vault access;
`UserAgentSession` resolves its exact audience/references only after native
binding succeeds. Failure stays an error, and the original pre-resolved API
remains a lower-level component entry point. The native fixture exercises this
shared request path and rejects a deliberately wrong ticket before a configured
invalid vault path or runtime directory is used.

`user_agent::handoff::UserAgentLaunch` carries that exact request and its binding
in a versioned, length-prefixed frame. The two-MiB payload limit is separate from
the small Authority command limit. Decoding rejects incomplete/trailing bytes,
unknown/duplicate fields and noncanonical encodings, then rechecks the existing
request and exact binding. Frame/template owners erase their buffers on drop;
callers still own input-buffer erasure, I/O deadlines and cancellation. The frame
cannot select service, executable or vault paths, and never grants a start lease.

`LaunchSender` creates a private, already connected message pipe for an explicit
inherited-handle list. `LaunchReceiver` checks the inherited endpoint type and
read mode, the live server's full user/logon/session identity and its installed
Desktop file identity. The shared overlapped I/O implementation now supports a
cancellation signal without changing service RPC limits. Cancellation requests
are followed by kernel completion before any buffer is released. Both endpoints
are consumed after one attempt, including uncertain failures. A bounded reply
correlates the received frame's SHA-256; it attests decoding only, before native
Authority binding. The caller still owns child supervision and must resolve
uncertain delivery through Authority.

`UserAgentChild` launches the installed image through an explicit inherited
handle list. It requires the exact medium-integrity lease owner and checks that
the caller's own session is still attached/active at the console. This client
preflight never obtains a console-user token or constructs `LiveConsoleSession`;
the SYSTEM Authority retains full SID/logon admission before runtime effects.
The launcher checks the created child's actual token and installed image before
sending configuration. The frame never becomes a command-line argument. Failed
creation preserves its cleanup context; any failure after process creation also
returns the retained child. A successful launch confirms decoding only, and
`wait_for_exit` separately observes the held process and retires its launch
worker. Neither observation constructs global Off. Once the agent can receive
configuration, this component never force-kills it: the Desktop supervisor must
revoke through Authority and retain the child until cleanup/exit is established.

`DesktopUserAgent` owns one LocalProxy/SystemProxy operation on a dedicated
native thread. It validates the shared request before preparation, retains the
original authenticated Authority connection, and only reports Ready after an
Active observation, the exact owned lease and a live held child agree. The
Authority answers the observation and the owned-lease request one at a time, and
when the Agent ends its run itself SYSTEM can commit Off and release the lease
between them; the Authority then refuses the lease with `Identity`. Only then is
the run observed once more: a run past every leased state is read as that
observation, and any other answer keeps the refusal. It polls
independently of UI refresh. Stop revokes on that same connection/context, then
observes agent exit and launch-worker retirement. Only a typed stale-revision
rejection of BeginStop permits another attempt, at most three in total; a new
attempt rechecks the owned context and revision. Other failures are preserved,
with partial process ownership retained for recovery. Returned Authority state
may still be Stopping/Recovering/Quarantined; no local observation creates Off.
Installed entrypoints, application-wide lifecycle integration and independent
global cleanup remain unassembled.

A start the engine refuses ends as it does on macOS. The engine host answers
`mixed_endpoint_in_use` or `controller_endpoint_in_use` only for a listen that
failed because its address is in use (on Windows also `WSAEACCES`, which
excluded port ranges give) at exactly the projected `cfw-system-proxy` endpoint
or the controller; a LAN listener another program holds and every other failure
to start a configuration the engine built stay `start_failed`. The UserAgent
exits with 0xCF31 or 0xCF32 for those two endpoints and with 0xCF30 for
`start_failed` or `construct_failed` (a configuration the engine could not
build), only when that refusal is its whole result, after its local cleanup and
the Authority's Stopped acknowledgement; any other failure exits with 1. Small
codes are not used, because 3 is also what the C runtime's `abort()` leaves.
When the stop that revoked the lease observes one of these exits, the Desktop
reports the refusal and still proves global Off. The backend then observes Off
for that run once more and retires it. A held endpoint is returned as
`MixedEndpointInUse` or `ControllerEndpointInUse`, from which the shared
coordinator retries, moves an automatic port or restores the previous core. An
engine that could not build or start the configuration is returned as
`SystemProxyRuntimeFailed` in the proxy modes and `Unavailable` in the tunnel
modes, the kinds macOS gives an engine its ProxyAgent or Packet Tunnel could
not create or start; the coordinator reports the failed start with Off proven
and nothing quarantined, or restores the previous core after a settings change.
A start whose Off is not proven remains `CleanupUnproven`, and its owner stays
retained.

`SystemProxyAuthorization` is a shared application contract. The Apple adapter
delegates to its existing native rights request without changing restoration
intent or error classifications. The Windows implementation runs current-user identity,
policy and ownership checks on a blocking worker. Authorization never changes
settings, starts/stops an engine or substitutes for a native ownership lease.

`WindowsSystemProxy` owns the current user's WinINet default/LAN HTTP and HTTPS
settings. It refuses service/session-zero, restricted, AppContainer and low-
integrity users, machine-wide proxy policy, prohibited proxy changes and an
existing explicit proxy/PAC. It does not change WinHTTP, RAS/VPN connection
settings or policy. Active autodetection is saved and restored with all original
option values; native UTF-16 is preserved without lossy conversion.

A SID-scoped global mutex serializes cooperating owners. A bounded private
journal binds the full engine context, projection digest, process ID/creation
time, endpoint and exact before/applied settings. Durable publication precedes
the first WinINet mutation. Activation reobserves the actual owned engine and
listeners before and after applying settings. Repeated activation must match
that complete binding. Recovery can reopen a crashed predecessor's record, but
only restores settings matching the original or application-owned values.
Other values are a conflict, and the journal remains. Native write/notification
failure does not promise rollback. Successful restoration requires OS readback
and journal removal before the authority stops the engine.

WinINet has no atomic compare-and-write operation against non-cooperating apps.
The adapter rechecks values and reports observed conflicts; it does not claim
elimination of that OS race. Synchronous native calls have no hard deadline.
The process owner installs a restoration obligation before the first possible
settings effect. Explicit stop and error cleanup restore settings before closing
the engine/control pipes; a restoration failure retains the process owner for
retry. Expired request waiters cannot independently close those pipes. Drop is
abnormal ownership loss and only attempts restoration; kernel job closure still
terminates the child. A durable record alone does not restore settings after a
process crash: application-wide user-agent/service recovery and desktop lifecycle
integration remain required. A settings restoration receipt is not global Off.

Native mutation tests require `CFW_NATIVE_PROXY_MUTATION_TESTS=1`, an absolute
`CFW_NATIVE_PROXY_RECEIPTS` output directory and `CFW_NATIVE_PROXY_SOURCE`. They are invoked
only in the disposable Windows engine CI job. They exercise an actual WinINet
HTTP request through the engine, restoration while the engine is still alive,
owner-process exit, stale-context rejection and an independent settings change.
Fixtures attempt exact cleanup even when assertions fail. Read-only package
tests do not opt into proxy mutation. Physical sleep/wake and multi-session
authority acceptance remain separate.

Microsoft documents [connection option allocation and restoration](https://learn.microsoft.com/en-us/windows/win32/api/wininet/ns-wininet-internet_per_conn_optionw),
[LAN versus RAS scope](https://learn.microsoft.com/en-us/windows/win32/api/wininet/ns-wininet-internet_per_conn_option_listw)
and [the proxy-change policy](https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-internetexplorer#disableproxychange).

## Tunnel

A Tunnel lease is bound to the lease owner's UserAgent, which hosts the engine
as in the proxy modes; there is no separate tunnel runtime role. SYSTEM owns
what Windows sees: one Wintun adapter, its link, routes and resolvers, and the
packet pump between that adapter's session and the engine's endpoint.

- The bound UserAgent sends `OpenTunnel` with the run's digest-bound network
  options. SYSTEM starts a dedicated host thread and answers `TunnelPending`;
  the UserAgent repeats the same request until SYSTEM offers the endpoint, at
  most `tunnel::OPEN_LIMIT` (which covers the first installation of the pinned
  driver). The Authority guard is never held while Windows creates an adapter,
  and each request renews the bound runtime's liveness. A lost offer is never
  offered again.
- The adapter's interface GUID is derived from the installation identity, so
  Windows keeps one network profile and a leftover adapter is found by
  identity. An adapter present when a run starts is refused, never adopted.
- The link gets NetBIOS off and router discovery, duplicate-address
  detection, forwarding and stateful configuration off, the endpoint MTU, and
  interface metric zero for routed families. Windows keeps addresses, routes
  and resolvers per interface GUID, so residual ones are removed before the
  address plan's addresses are assigned. Every setting is read back.
- Once the link is configured, SYSTEM places the endpoint in the UserAgent
  (`EndpointHandoff`) and offers it once; `ConfirmTunnelEndpoint` compares the
  UserAgent's own copy and starts the pump with a `DeliveryPolicy` built from
  the assigned addresses. The engine inherits the adopted endpoint.
- Ready must attest SYSTEM's own pump bounds (`tunnel::packet_pump_limits`).
  Only then does SYSTEM install the routes, each family's default route less
  the macOS provider's excluded ranges, and the address plan's DNS peers as the
  adapter's only resolvers, and read them back before Active is published.
- When the lease leaves Starting/Active, SYSTEM expects the engine to close
  its endpoint. It retires the host once the runtime Job is empty, or at once
  when the stop is quarantined or recovering: the pump finishes or stops, the
  session ends, the adapter closes, and its absence, by interface and by device,
  is observed within 15 seconds.
- An endpoint that was offered and never confirmed is retired on the first
  supervision tick after the lease left Starting. Only the bound runtime of a
  Starting lease can confirm it, so SYSTEM drops the handoff: its server end
  and its own client reference close, and the copy in the UserAgent is dead.
  This covers a UserAgent that dies or fails to adopt the endpoint, and a stop
  that arrives between the offer and its confirmation.
- Off for a Tunnel record needs an empty Job, the host thread's exit, the
  observed absence of the adapter and no handoff left with SYSTEM. After a
  SYSTEM restart a recovery host removes the installation's Wintun device by
  GUID (`DIF_REMOVE`) and proves its absence first. Every address, route and
  resolver names the adapter, and nothing is written to another interface,
  proxy settings or firewall policy, so removing the adapter restores the
  network. Only the NetBIOS setting is kept, under the adapter's own interface
  GUID.

Windows may still send name queries to other interfaces' resolvers; the
adapter's resolvers are preferred, not exclusive. A family the profile does not
enable is not captured, as on macOS. The installed-host `Tunnel` suite runs the
product through the shared backend with real system DNS and HTTP traffic.

DNS and WebRTC leak protection are route rules of the shared projection, as on
macOS, and the pump carries their refusals back. With the switches on, a
connection to port 853 is reset at its socket at once. A refused datagram, STUN
or UDP to a mail port, draws an ICMP port unreachable report from the engine;
the delivery policy admits it, since it quotes a packet Windows sent from the
adapter, and Windows' ICMP layer counts it. On the hosted Windows Server 2025
runner, Windows Defender Firewall then drops it at the filtering platform's
inbound ICMP error layer (filter origin `Query User Default`: the probe program
has no inbound rule), so the socket is never told and the program waits for its
own timeout. Windows also checks that the adapter's on-link neighbours
are reachable, and gVisor advertises every address the engine routes; the
policy refuses those advertisements with the rest of neighbour discovery and
counts them apart (`RefusalReason::Neighbor`). `native-wintun-probe
--engine-forwarding` runs the engine with both switches off and on, and judges
each refusal from the socket, the pump, the adapter and the stack's counters.
The installed GUI session turns both switches on and off while TUN Mode runs and
checks the rules table, a DNS over TLS connection, a STUN request and HTTP
through the tunnel.

TCP concurrency is the shared projection's `route.tcp_concurrent`, as on
macOS: the engine host is built from the same patched source, and no check of
the start request depends on the option. The profile probe's admission takes
the option, written as `true`, beside the default resolver, so a latency test
of a stopped core dials as the running core does. It also takes the inline
rule sets the probe's DNS rules name, which the shared projection declares for
a profile whose DNS policy names a rule provider, and refuses a set the probe
would have to read or fetch. The installed GUI session turns the switch off
and on again in Settings.

The runtime settings session of the installed GUI changes the local port, LAN
sharing, the log level and the TUN MTU through the Network settings and the
General page. It reads each MTU back from the adapter's IPv4 interface, and
sends one request to the LAN listener from the only trusted source and one
from the loopback address. Whether another device reaches that listener is
decided by the Windows firewall, for which the product writes no rule; no
check observes it.

The installed product cannot be made to lose its lease between the offer and
the confirmation: they are two consecutive calls of its UserAgent.
`native-service-fixture --installed-unconfirmed-endpoint-validation` covers that
window. A disposable SYSTEM service hosts the real Authority and loads the
installed Wintun. A fixture UserAgent binds, repeats `OpenTunnel` until the
endpoint is offered and ends its lease without confirming, once by exiting and
once after acknowledging a stop. The service then runs the Authority's own
supervision at the product's interval, and each record must reach Off with its
adapter gone. Each case has its own Authority and leaves a receipt.

## Combined mode

A combined run is one engine with both: SYSTEM's adapter, routes, resolvers
and packet pump as in a Tunnel run, and this user's WinINet settings as in a
SystemProxy run, naming the engine's loopback `cfw-system-proxy` listener. The
Authority records it as `RunMode::TunnelSystemProxy`. `RunMode` is the Windows
record of what a run owns. It serializes under the names of the shared
`authority_v1::AuthorityMode`, which stays the macOS contract and has no such
value: on macOS the proxy is part of the tunnel's own network settings. Records
and peers of the three earlier modes read as before, and the journal schema is
unchanged.

- Start goes tunnel first, proxy second. The durable proxy journal is
  published before Bind, and an existing explicit proxy or PAC, a policy or
  another owner refuses the start there, exactly as for a SystemProxy run. The
  UserAgent then opens and confirms the tunnel endpoint, starts the engine and
  sends `RouteTunnel`: SYSTEM installs the routes and resolvers while the lease
  is still Starting. Only then are the proxy settings applied, so they never
  name a run without its tunnel. Ready still attests SYSTEM's pump bounds.
- Stop restores the proxy settings first, while the engine still serves, as
  for a SystemProxy run. SYSTEM retires its network by itself: once the
  processes of the run are gone, or at once when the stop is quarantined or
  the lease is in recovery. It waits for no Desktop.
- Off needs both proofs and has one committer. It is recorded only through
  the proxy proof of a Desktop of the same account (`ReconcileProxyCleanup`),
  and SYSTEM accepts that proof only while it itself observes the adapter
  absent and the endpoint handoff retired. A proof that arrives earlier is
  refused with `CleanupUnproven` and records nothing: the settings are
  restored already, and the Desktop gives its proof again until SYSTEM has
  retired the network. SYSTEM alone never records Off for a combined run,
  because it cannot read or restore another account's settings.
- After a crash, a sign-out or a restart the record therefore waits in
  Recovering with its network already retired, until a Desktop of that account
  restores the settings. A SystemProxy record waits the same way.

`RouteTunnel` is a UserAgent command, admitted only for a combined lease in
Starting whose pump runs; with it the wire version is 9. The installed-host
`Combined` suites run the product through the shared backend: traffic through
the proxy listener and through the adapter, a start that fails after the
adapter exists, a terminated UserAgent, and a run abandoned with its proxy
applied, whose network SYSTEM retires alone and which the next Desktop brings
to Off.

## Service peer admission

`LocalServicePipe` opens a fixed local named-pipe path from a validated service
name and closed `Desktop`/`UserAgent` role with identification-only SQOS. It owns
a native message-mode handle without raw-handle import or mutable access to the
inner client. `WindowsServicePeer` binds that
exact connection to a retained SCM service object, live PID/creation time and
the file identity of an already hash-verified installation executable. A new
pipe cannot reuse the old admission. The expected name, path and hash must come
from the trusted installation; neither IPC nor an adjacent untrusted receipt is
a trust root.

The adapter requests query/read-control SCM rights and limited process-query
plus synchronization rights. It does not request SYSTEM-token access, start or
reconfigure services, or elevate the UI. The service must be a running dedicated
process in session zero, configured as LocalSystem with the exact quoted image
and no arguments. The owner must be SYSTEM or Administrators; other principals
may query, but may not change configuration, start/stop/control the service, or
rewrite its security. All observations are rechecked before admitting a result.

Before publishing the endpoint, the dedicated SYSTEM service calls
`configure_service_process_observation`. This replaces only its own process
DACL, retains SYSTEM/Administrators control and grants authenticated users
`PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE`. It verifies a SYSTEM or
Administrators object owner independently of the required SYSTEM primary user,
the protected DACL and exact ACE readback. The helper rejects a non-SYSTEM primary
identity, another session, an AppContainer or restricted identity before mutation.
It does not grant access to process memory, modification, handle duplication or
the SYSTEM token. Without these explicit query rights the ordinary UI correctly
fails admission instead of elevating itself or dropping live-process checks.

Microsoft specifies that [service configuration may describe the next launch](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-queryserviceconfigw),
so the live image is verified independently. This does not inspect the running
service token: the trusted service must check its own SYSTEM identity before
opening its endpoint. Missing, stopped, inaccessible and conflicting services
are errors, never global Off or a readiness proof. The full privileged backend,
runtime authorization, service installation/signing and lifecycle supervision
remain separate work.

`LocalServiceListener` binds a fixed role to an already verified client image
from the trusted installation. Each complete message is immediately checked
against its native last-message token, retained primary process, file identity,
SID, logon authentication ID, session and integrity. Request fields cannot
choose a role or supply the native identity. Only the subsequent authority
layer can decide whether that observed user/session has a current runtime
lease; this transport does not grant one.

The dedicated worker uses one native overlapped read per Windows message and
does not prefetch. This follows the
[last-message token contract](https://learn.microsoft.com/en-us/windows/win32/api/namedpipeapi/nf-namedpipeapi-impersonatenamedpipeclient).
The listener rejects remote clients and gives ordinary clients only individual
data/attribute/query rights, excluding
[creation of further pipe instances](https://learn.microsoft.com/en-us/windows/win32/ipc/named-pipe-security-and-access-rights).
It reserves at most 15 connections and retains a fresh listening instance;
listener poll deadlines retain the exact pending/completed connection for the
next poll. Explicit listener close cancels and drains pending native I/O before
releasing its stable `OVERLAPPED` storage. Accepted, abandoned and failed instances
are replaced without recycling them for another client. A client may open the fresh
instance before the listener connects it; one that also closes its handle first
makes [`ConnectNamedPipe`](https://learn.microsoft.com/en-us/windows/win32/api/namedpipeapi/nf-namedpipeapi-connectnamedpipe)
report `ERROR_NO_DATA`. That is neither a connection nor a listener failure: the
instance is replaced and the poll continues until its deadline. Messages are bounded by the shared 1 MiB
envelope limit, with at most one pending request per connection. Requests and
replies must match the exact connection and sequence. Buffers are zeroized.

The installed service keeps the latest failure of each stage as
`last-runtime-error-<stage>.json` in its private `diagnostics` directory. A write
takes the directory's transaction lock, which waits at most 3 s, and flushes the
file and the directory. So failures are noted in memory, and a single writer
thread writes every pending record under one hold of the lock. A file that
cannot be replaced holds back only its own stage. A write that fails leaves the
stage's record pending, to be retried 1 s later. When the record is written, it
carries `deferred_attempts` and the last `deferral` reason. A diagnostics write
never stops the service. A record still unwritten when the service ends becomes
part of its exit error.

`ServiceChannel` authenticates the service before sending and after receiving.
An I/O, identity or ordering failure closes the channel; a timed-out command is
delivery-uncertain and is never replayed automatically. Low-level pipe I/O
poisons the handle on failure so it cannot be readmitted. Cancellation drains
the exact native operation before releasing its buffer. Kernel completion can
outlast the requested deadline, so callers must keep the worker alive until it
returns. These are blocking worker APIs, not UI-thread operations.

The `native-service-fixture` example installs two uniquely named disposable
SYSTEM services only with `CFW_NATIVE_SERVICE_MUTATION_TESTS=1`. It checks actual
SCM/pipe/image identity, another SYSTEM peer, ACL/configuration changes, a
byte-identical replacement file, missing/stopped services and a medium-integrity
client with Administrators disabled and `DISABLE_MAX_PRIVILEGE` applied. Only the
new token's default DACL grants its user/SYSTEM control of its new objects; the
runner's elevated default DACL would otherwise depend on the disabled group.
The client also requires access denied for service memory/mutation rights and
SYSTEM-token queries. Separate installed desktop and user-agent file identities
exercise both roles. The fixture additionally rejects a wrong role, an identical
client file copy, a medium-impersonated message queued before a primary-identity
message, oversized messages and ordinary-client pipe-instance creation. Client
and server read deadlines are exercised separately, followed by a fresh successful
exchange. The fixture serves each role serially; connection saturation is not
yet native-tested. All 17 service/transport cases passed on hosted Windows at
[`50a3db7`](https://github.com/billlza/cfw-rs/actions/runs/39184109050/job/117842791151);
the downloaded source-bound receipt and all three client reports were audited.
The client uses a temporary user/SYSTEM-only window station and desktop at medium
integrity; the controller restores its prior selections before launch. Existing
user-object ACLs are not modified. This is not desktop UI qualification.
The fixture stops and removes
the services, waits for their processes and verifies deletion before emitting a
source-bound receipt. The fixture is not shipped as a product service. Package
tests never install services. Native execution must pass before this boundary is
reported as verified.

## Live session and role authorization

`NativeUserSession` preserves the full SID, logon authentication LUID and Windows
session number as one native observation. A later logon by the same account is
a different owner. The released Mac `owner_uid` wire field is unchanged; a
Windows SID is never truncated or hashed into that numeric identity.

`LiveConsoleSession` runs only inside the validated SYSTEM service. It resolves
the physical console session, requires an active connection state and compares
two fresh primary-token observations. The
[console-session API](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-wtsgetactiveconsolesessionid)
and [WTS user-token API](https://learn.microsoft.com/en-us/windows/win32/api/wtsapi32/nf-wtsapi32-wtsqueryusertoken)
provide these observations; user tokens are not impersonated or returned to the
client. Token handles are closed. WTS/permission failures stay errors. A missing
console denies admission and says nothing about globally restored network state.

`authorize_service_request` binds the pending request to that current console
logon. A user-agent method additionally needs the service's exact lease owner;
only a dispatcher-selected connection/bound-lease observation can admit no
lease, and it still rejects another logon's lease. The API rechecks the actual
pending connection/message/image after the WTS calls and retains the process
object. Authorization failure closes the connection. Callers hold their
lifecycle/lease guard through admission and dispatch; this peer authorization
does not allocate a runtime lease or bypass command/context checks. Session
change, process loss and heartbeat supervision remain required runtime work.

The native fixture now exercises this authorization before responses, with
fixture ownership established by an admitted desktop. It adds real no-lease
and foreign-owner rejection plus the narrow unleased observation case. This
fixture owner is not a durable product lease. The initial 21-case run reached
the final service exchange, then failed with a closing pipe. Its ordinary-client
authorization checks passed, but the complete native gate did not. A delayed
terminal-read case and exact read/write diagnostics are now included (22 cases)
to distinguish reply lifetime from connection timing. That 22-case run passed
at `8d1bd4e`, including the delayed read; it did not explain the earlier failure.
A bounded 256-exchange post-stop connection test is now added (23 cases); its
first error fails the test without retrying a request. It reproduced a closing
pipe on exchange 33's first write. Listener polling now preserves in-flight
accepts across wait deadlines; native completion/worker-transfer regressions
and the full stress case must pass before this repair is considered validated.
RDP/session switching,
lock/unlock and sleep/wake behavior remain separate qualification gates.

`WindowsEngineGenerationStore` implements the shared generation-store contract
through the authenticated SYSTEM Authority. The service enrolls its installation
UUID before serving preparation requests and remains Recovering until independent
cleanup passes. Desktop clients load the identity and reserve the exact next
generation through a compare-and-swap command; UserAgent clients have no allocator
role. The adapter binds its first confirmed installation/epoch and never creates
a local identity when the service is missing or an observation fails.

The existing authority journal now stores allocated generation separately from
the most recent runtime root. Reservations are allowed only in Off, survive
restart and checkpoint compaction, and grant no runtime capability. Prepare
requires the current allocation to be newer than the last consumed generation.
Stale requests, exhaustion and uncertain publication return errors; no lost
reply is retried. Installation identity and allocations share the same existing
file/registry transaction and rollback checks, rather than independent stores.
The Windows development journal payload is schema 3: earlier schemas are rejected
explicitly, without resetting or silently migrating prior records. The former
per-user Credential Manager lineage is not imported or deleted. Global cleanup,
installed entrypoints and the application backend remain separate integration.

The journal retains both the configuration content hash and full configuration
identity hash, unchanged from preparation through recovery and cleanup. A
Desktop client may use `ReadRuntimeScope` to read the committed operation and
controller policy phase for its account, including a previous logon's recovery
record. The reply includes the full original owner, operation, lease and root;
it is metadata, performs no fresh OS liveness observation and grants no lease
control to the new connection. UserAgent clients cannot use this command.
Unknown publication fails explicitly; missing fields cannot become an empty
scope, and Recovering with no operation is distinct from Off. Credential
lifecycle integration must still correlate persisted bindings under a lifecycle
guard; this query alone does not implement credential collection or prove global
cleanup. Existing mutation admission still requires the exact owner and channel.

`WindowsCredentialLifecycle` now supplies the synchronous LocalProxy/SystemProxy
integration. Desktop preparation durably publishes a bounded, canonical record
of the root, operation, audience, credential slots, mode/options and both hashes
before sending Prepare. A current-user mutex covers that publication and request
as well as vault provisioning/rebind and both GC phases. Each GC call reloads
the record and obtains a fresh authenticated recorded scope; it checks the full
identity and protects the exact audience even when absent from the repository.
Recovery and uncertain publication never become an empty binding set. A missing
vault with protected runtime references is a distinct error, not MissingVault's
legitimate empty-store case. Only confirmed service Off allows the retired
runtime binding to stop protecting credentials. No templates, controller keys,
tickets or resolved credentials enter this record.

The native runtime fixture uses a shared current-user DPAPI vault in distinct
Desktop/Agent processes, exercises real GC while the engine remains active, and
checks stale pre-start previews plus missing/corrupt bindings, missing authority
and a missing protected vault. Global cleanup remains injected. Independent
global recovery, Tunnel/persisted candidate bindings and the complete application
factory are still separate integration work.

The same lifecycle now implements all five `CredentialVaultProvisioner` methods
for the application. A Tokio executor with time enabled runs bounded blocking
work; clones share four permits, reserved before copying borrowed secrets. The
calling thread must first pass the impersonation check, so offloading cannot
silently discard its security context. Native operations check identity again.
The owned provisioning transfer has no serde/Clone/Debug interface, is bounded by
the existing 448 KiB secret budget and erases its copies on drop. Provisioning
uses the same immutable vault transaction as the borrowed synchronous API.

Queued work has a 15-second admission deadline and a 30-second completion
watchdog. Cancellation and vault admission race through one atomic decision;
the check occurs after acquiring the native lifecycle lock and, for GC, after
the authenticated scope observation. Expired or cancelled pending work cannot
later enter the vault. Once admitted, abandoning a future or timing out does
not imply rollback: the worker retains its permit, buffers and native guard
until it retires. A timeout or wrapper cleanup failure after admission reports
`OutcomeUnknown`; a protected missing vault maps to Corrupt, never the UI's
empty-store MissingVault branch. No uncertain mutation is retried. This follows
[Tokio's blocking task cancellation contract](https://docs.rs/tokio/1.53.1/tokio/task/fn.spawn_blocking.html).
The factory still needs to install this adapter in the full Windows application.

The shared coordinator pins a backend's declared runtime platform when its actor
starts. Windows user-agent/tunnel-service owners have distinct wire names from
Apple owners. Start, restart and status paths retain exact owner/context/digest
checks. These contracts prepare the application seam; they do not instantiate a
Windows service or remove the desktop application's existing build restriction.

`NativePeerProcess` observes the actual named-pipe peer PID, retains the process
handle and creation time, and records its full SID, logon authentication ID,
session, integrity level, AppContainer and restricted-token state. These types
cannot be constructed from deserialized caller claims. Server-side verification
must follow a request read: the pipe's last-message token must also match the
observed process identity. The synchronous token capture immediately restores
the observer before inspecting data or returning; restoration failure terminates
the process instead of continuing under an unknown security context.

This is peer observation, not publisher or SCM service authentication, and not
permission to change network state. The caller must serialize reads/admission
on a fixed pipe instance. An unprivileged UI may be unable to query a SYSTEM
process token; permission failures stay errors, and this helper must not be used
to require UI elevation or assume that any SYSTEM peer is the product service.
The service connector uses `WindowsServicePeer` for SCM identity and trusted
installation binding, with query-only process access instead of SYSTEM-token
inspection by the UI.

The child has no console window. It is assigned to an unnamed, non-inheritable
Windows Job Object before the first request is sent. The job has
`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` and no breakaway flags. See Microsoft's
[Job Objects contract](https://learn.microsoft.com/en-us/windows/win32/procthread/job-objects).

One sequential pipe worker exchanges bounded length-prefixed JSON. Protocol,
session, request sequence, PID, engine version, state and configuration digest
must all match. Engine failures return closed error codes without configuration
or raw diagnostic text. Unstructured stderr is not persisted or forwarded;
observable runtime logs remain available through the authenticated Clash API.

`start` and `observe` require a live retained process handle and Windows TCP
listener-table evidence for every projected TCP endpoint. `stop` requires the
actual `Box.Close` success reply, exit status 0, completed pipe thread, empty job
and no listeners owned by the retained process. It returns only `StoppedChild`,
which says nothing about global system proxy/TUN restoration or other owners.

`check` uses a disposable worker to parse the exact resolved configuration,
construct the real engine and close it without calling `Start`. Success also
requires exit 0, completed pipe I/O, an empty job and no owned listeners. Its
`CheckedConfiguration` receipt is distinct from running and stopped receipts.

Each operation accepts a nonzero timeout up to 120 seconds. A failed operation
terminates the owned job and allows a separate five-second cleanup interval;
cleanup failure is reported together with the original error. Drop is emergency
cleanup and never produces a successful stop receipt. A background thread whose
OS I/O cannot be retired within cleanup is not reported as successfully joined.

## Validation

`UserAgentSession` binds a checked `UserAgentPlan` through the native Authority
channel before starting the child. The plan separately checks the configuration
bytes digest and product identity digest, and that the lease records the
projection's own mode; a pre-resolved configuration carries no network options
and cannot plan a run with a tunnel. A dedicated control worker renews the same
bound connection while native
engine operations run. Revocation interrupts engine RPC waits; an
Authority/transport failure remains an error. The synchronous lifecycle owner
must run on a dedicated thread, and its caller retains it on failure for
explicit cleanup/recovery.

Ready requires observed child listeners, exact proxy ownership for SystemProxy
and an authenticated Authority acknowledgement. Stop restores the exact prior
proxy settings before stopping the child, then observes its retained process,
empty job, drained control worker and absence of owned listeners. Only these
observations produce the per-instance Stopped report. Failed restoration keeps
the child owner and journal, closes the Authority control worker and returns the
error. No result here constructs independent global `CleanupEvidence` or Off.

The engine CI job also invokes `native-service-fixture --runtime-validation`
with both service and proxy mutation opt-ins. It runs a medium-integrity,
non-administrator UserAgent through an actual temporary SYSTEM service and the
real engine, checks HTTP traffic in LocalProxy and SystemProxy modes, and tests
Authority-driven cancellation of both modes. The fixture verifies held process
exit, released listeners, original proxy settings, native Stopped replies and
service deletion. A distinct Desktop image/process prepares the original shared
request and sends a launch frame larger than the private pipe's buffer hint
to each medium-integrity child through the product `UserAgentChild` launcher.
The runtime Desktop itself now runs at medium integrity with administrator
membership disabled; elevated setup remains in the outer disposable fixture.
Only its input/output handles are inherited;
the receiver authenticates the installed Desktop image and acknowledges the
decoded frame through the inherited duplex channel. The product
`DesktopUserAgent` owns preparation, readiness observation, ongoing supervision
and revocation; the fixture checks that an unrelated invocation and expired
stop request leave the preparation usable. The launcher joins the cancellable
writer after observed exit. The
parent uses its original controller key to verify authenticated access and also
checks unauthenticated rejection. Test-only readiness files contain process and
operation IDs, never templates, keys or tickets; they grant no capability.
Initial/final global cleanup evidence is still test-injected, so
these checks do not prove production global recovery or an assembled backend.

Native transport tests separately force reads and full-pipe writes into
`ERROR_IO_PENDING`, cancel those exact operations, and observe their final
`ERROR_OPERATION_ABORTED` result. Other tests cover frame/ack correlation,
deadline without an acknowledgement, cancellation and a byte-identical copy of
the wrong parent executable. These native tests require Windows execution;
cross compilation alone does not establish their runtime result.

The native CI job builds both the stock CLI and worker twice using independent
Go caches. The existing HTTP/SOCKS TCP/UDP smoke test still covers the CLI. A
mandatory Rust integration target uses the real worker and shared projection:

```powershell
cargo test --locked -p cfw-windows-engine --features native-engine-validation --test native_engine -- --test-threads=1
```

The job supplies `CFW_ENGINE_HOST_PATH`, `CFW_ENGINE_HOST_SHA256` and
`CFW_ENGINE_HOST_VERSION` from that exact build. Missing inputs fail. Tests cover
all four projected modes with both listener ports deliberately occupied, real
HTTP traffic, controller authorization, normal stop and listener release,
startup conflicts, process crash, deadline cleanup, owner drop and wrong binary
or version rejection. The credential test uses the real DPAPI store and engine
to authenticate a SOCKS outbound and return HTTP data. Its peer binds the
runner's own private IPv4 interface because validated remote proxy endpoints
reject loopback IPs. It sends no traffic to an external proxy and does not relax
endpoint validation. These checks do not establish TUN, global service recovery,
interactive UI, sleep/wake, installation/update, signing or release acceptance.
