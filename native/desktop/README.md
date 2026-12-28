# Native desktop development

## Architecture

The macOS executable hosts SwiftUI in an AppKit window. The Windows executable
uses C++/WinRT and WinUI 3. Each links the Rust static library built from
`apps/cfw-tauri-shell`. The historical package name is retained for workspace
and release tooling. The library runs in process. There is no listening UI
server, HTML renderer, WebView control, or JavaScript command bridge.

`include/cfw.h` defines launch, request and list search functions. The application owns the
notification and main-thread scheduling callbacks until process exit.
The native caller copies response bytes before returning. Rust copies
request bytes before returning from `cfw_call`. A rejected submission has no
callback. The native shell tracks accepted request IDs until a response arrives.
`src/router.rs` under the Rust package validates the command name and argument
keys before typed decoding. Existing Rust services enforce startup, engine,
credential and update admission.

The General page initially opens Overview. Each host persists the last page
and the General and Connections subpage selections independently. The history
belongs to one authenticated stream. Counter resets, gaps over three seconds
and replacement connections start a new series. Unavailable rates render as
a dash. A frame reports the full connection count and carries at most 4,096
rows. Only the inspected connection carries its 30-second series. The overall
chart covers 60 seconds. Active network diagnostics require a user action.
The optional UDP check uses application sockets and cannot measure a browser's
WebRTC policy.

Log, rule and connection search uses the same bounded Rust regular expression
engine. Invalid or unsupported syntax, patterns above 1,024 UTF-8 bytes and
compiled programs over budget use labeled case-insensitive literal search.
Connection sorting uses observed rates and UTC instants. Unknown values sort
last. Three options last for one session. The timeout filter permits group
overrides. Hiding processes also removes them from search. After a confirmed
live node or mode change, connection cleanup requires the same nonempty active
stream as before the request. Paused and replacement streams are excluded.
The dashboard echoes `close_before_ns` as a decimal string. It identifies a
single confirmed change on that stream for up to 30 seconds. A newer change
invalidates it. The controller's connection start time cannot tell which
outbound served the first request during a switch.

Cleanup rechecks the live selection and takes a fresh connection snapshot
under the runtime change lock. For a node change it follows the recorded
leaf-first chain to the direct member of the changed group. A different group
sharing a leaf is unaffected. For a mode change it matches the exact recorded
rule and action against the ordered rules. Inactive mode rules and rules
shadowed by the new mode are retired. Earlier independent rules survive.
An ambiguous route, invalid or duplicate ID, or unreadable start time cancels
the plan before any deletion. The explicit close-all action remains available.
A live change followed by a failed save reports the error and honors the
cleanup preference. Reselecting the live value retries the save without
requesting another cleanup.

The hosted Windows installation job exercises the native command path with
the verified engine from the development package. It opens HTTP CONNECT and
SOCKS5 connections during node and mode changes, holds a write acknowledgment
across cleanup, and forces a save failure by occupying a temporary profile.
The test uses no system proxy or TUN. On macOS, set `CFW_ROUTE_TEST_CLI` to
a local build of the pinned sing-box CLI with `with_clash_api`. Run
`CFW_TEST_NATIVE_ROUTES=1 cargo test --locked -p cfw-tauri-shell --lib -- --exact commands::profiles::tests::route_cleanup::real_route_cleanup --nocapture`.
The unmodified CLI runs with TCP concurrency off. File sharing denial is
specific to the Windows test.

### Windows cloud regression

Dispatch **Native desktop** on the desired branch. It calls the shared
Windows workflow on the same commit. Pull requests and default branch
pushes already run those contracts separately. Enable `retain_windows_msi`
to keep the unsigned development package alongside the synthetic receipts.
The installed lane fails if a matrix, receipt, required engine or Windows
file-sharing check is missing. It never reads an installed user profile.

- `overlaps.jsonl` contains 64 combined groups, 48 node/mode groups and 16
  failed-save groups. Every group has two pre-existing streams, five pairs of
  CONNECT/SOCKS5 clients, and a post-confirmation control. Every fourth round
  leaves automatic cleanup off. All 128 groups run without holding the
  controller request or response. The native client echoes a random challenge
  and an increasing per-socket sequence. Retry is checked on every survivor.
- An additional 16 groups in `boundaries.jsonl` hold the real controller
  request or response to guarantee traffic on both sides of the change.
  Their 208 sockets are counted separately from the original 1,664.
- `callbacks.jsonl`, `timing.jsonl`, and `writes.jsonl` cover 96 callback
  cases, 48 delayed requests, 88 delayed replies and 60 groups of five
  unique payloads. A write recorded by the peer can lose its acknowledgment
  when its route is deliberately retired. Assert the commit independently.
- `direct.jsonl` records six additional callbacks and 30 commits. The Direct
  rule and a selector both resolve to the same outbound A and same TCP
  receiver. Assert the two routes differ before cleanup, then verify each
  old and new socket and each held acknowledgment.
- `process.jsonl` checks 340 observed exits from 13 named Windows processes
  using 19 policies, native JSON and Clash import, HTTP and CONNECT. The
  profile suites record 33 catalog cases, 51 protected-store decisions and
  87 metadata edits. The latter include 33 writes from another process.
- `summary.json` binds checksums and counts to the commit, package, and
  engine. These files contain test data only. The desktop job separately
  exercises WinRT with 219 observations and 714 synthetic history cases.
  A virtual adapter match does not establish physical Wi-Fi behavior.

The desktop lane also builds a separate WinUI executable. Its XAML buttons
use the shipping click and response handlers with a test-only command
transport. UI Automation peers exercise duplicate clicks, delayed editors,
pending drafts, root field selection, cached providers, stream retries,
cancellation, recovery, group refresh and offline selections. These
controlled replies test the UI contract. The live table must keep its row and
detail controls through traffic changes. The installed test retains the
original UI Automation peers until a downloaded byte changes the inspector
counter, then opens the new data. A separate XAML test also covers a reused
ID, a stale confirmation, stream replacement and hidden process metadata.
The engine also probes two local
SOCKS receivers at its normal 30-second URLTest interval. Reversing their
latency must change both the snapshot and the next socket's observed exit,
with the original socket intact. Separate tests hold real Windows files
during settings repair and updater cleanup. The installed application must
switch between four languages and retain each of the three themes on reload.

Manual runs retaining a development MSI also retain a standalone read-only
`network-context.exe` with its own source and digest. Run `--sample` for
16 redacted observations. On a stable physical Wi-Fi connection, run
`--check-wifi` and type the expected current SSID locally at the prompt.
The SSID is case sensitive, spaces included. Share only the result lines.
Exit 0 requires 16 exact matches in check mode. Exit 2 means incomplete
coverage, including a wired interface, missing profile or denied access.
A mismatch or observation error fails. No network or permission change
is needed. The hosted runner only performs the observation mode.

For a local macOS subset, compile `tests/interaction_state.cpp` with C++20,
export its `--route-policy` result as `CFW_TEST_ROUTE_POLICY`, and run the
above Cargo command without `--exact` and with the test filter shortened to
`commands::profiles::tests::route_cleanup::`. Use `--test-threads=1`.
Set `CFW_WINDOWS_EVIDENCE` to a new empty directory to inspect JSON lines.
The Windows checker deliberately rejects this subset.

Windows process rules try the literal spelling first. For a case variant on a
local drive, the host checks both names against the file identity on disk.
Name rules look in the running image's directory. Full paths must match the
same drive and directory spelling apart from case. Inaccessible files and
network paths retain literal matching. Rule priority stays in profile order.

Credential forms return the document digest shown at open time. A source URL
edit also returns the source revision and omits an unchanged name. The backend
checks the document and source under the repository lock. Echoing the name at
open time preserves a concurrent rename. Entering a different name changes
both fields. Provider rows belong to
one selected profile and one successful read. Every action echoes the selection
and revision from that read. The revision covers both the document and its
separately stored sources, without exposing their URLs. A failed refresh leaves the
last good list for that profile visible and read-only until a successful retry.

## Build and check

Run commands from the repository root. Use the pinned Rust toolchain.

- To check the Windows interaction state without a Windows SDK, run
  `mkdir -p target && c++ -std=c++20 -Wall -Wextra -Werror native/desktop/tests/interaction_state.cpp -o target/interaction_state && target/interaction_state`.
  This exercises the state helpers shared with WinUI. Control rendering and
  callback delivery still need a Windows run.
- On Apple Silicon, run `bash native/desktop/tests/verify-macos.sh`. This builds
  a development app, launches real windows with a separate preferences domain
  and home, checks missing-service rejection, captures the pages, and checks
  navigation restoration. The script also builds the regular app in
  `target/native-dev` and checks that validation leaves its binary unchanged.
  Use `bash native/desktop/build-macos.sh` to build that app on its own.
  Both hosts use a development identifier. They cannot operate the installed production services.
- To run the linked HTTP test, build the source-pinned Libbox dependency, then
  run the CFWNativeTests scheme of `native/macos/CFWNative.xcodeproj` on macOS.
  The linked test sends an HTTP request into a live mixed listener. The loopback
  origin returns a unique response. The test also checks listener release.
  This does not exercise the operating system's installed proxy or tunnel.
- On Windows x64, use a Visual Studio Developer PowerShell with MSVC, the
  Windows SDK, Python 3.10 or later and PowerShell 7. Run
  `./native/desktop/build-windows.ps1`. Launch
  `target/native-dev/Clash for Windows.exe` with the corresponding Windows App
  Runtime installed. The WinRT generator reads the transitive WinMD
  declarations referenced by Microsoft.UI.Xaml. The bootstrap DLL and the
  executable are the runtime files for the UI. The build inspects executable
  imports and the smoke test checks loaded process modules.
- The [native workflow](../../.github/workflows/native-desktop.yml) separates
  window checks from the installed runtime test. The installed test builds
  a development MSI, verifies the package and ordinary-user process identity,
  drives the native profile editor and tests the local listener, WinINet,
  TUN, and combined operation. The route check requires a fresh interface,
  the expected connection source and the Microsoft connectivity response.
  The script verifies restoration of the proxy and listener, opens native
  settings editors, samples light, dark and system appearance in the client,
  and uninstalls the MSI. Run this lane only on an empty, disposable hosted
  worker. The window job alone does not exercise installed services.
  A manual Native desktop run can set `retain_windows_msi` to keep the
  installed lane's unsigned development MSI, manifest and build receipt as
  a seven-day Actions artifact. Match the receipt source to the commit and
  verify the MSI and manifest SHA-256 values before testing on an isolated
  Windows x64 installation with Windows App Runtime 1.8. The receipt describes
  the build. Check the workflow separately for each runtime test result.

## Compatibility and update verification

- Run `python3 native/desktop/tests/verify-051.py <previous-checkout> [report.csv]`
  against a checkout containing tag `v0.5.1-build.51006`. The script binds
  each identifier to its native source location. It cannot verify the
  semantics of a live command.
- Run `python3 native/desktop/tests/verify-data.py <previous-checkout>` with
  that exact tag checked out. The two builds share a temporary test directory
  only. The older reader must preserve newer settings it cannot interpret.
  The test also restores the pre-upgrade files to a second directory. It
  verifies rejection of each new setting and checks both readers after
  explicit edits restore compatible values. Installation failure never
  resets policies. Arbitrary desktop downgrades remain unsupported.
- On macOS, place the GitHub application archives and matching signatures in
  `<assets>/v0.5.1/` and `<assets>/v0.5.1-build.51006/`. Run
  `bash native/desktop/tests/verify-macos-update.sh <assets>` to verify
  historical hashes, signatures, atomic exchange and compensation in a
  temporary directory. This never launches those apps or operates services.
  Historical archives lack the additional ML-DSA signature now required.
- The Windows upgrade lane builds the old desktop, authority and WiX layout
  from the previous tag. Both sides use the same checked engine and Wintun
  payloads because the historical engine failed vulnerability scanning.
  Separate source identities are recorded for the engine and desktop.
  Qualification-only MSI copies inject failures during maintenance and
  after activation. The successful upgrade uses the ordinary development
  package. A subsequent lower-version install must be refused.
- The copied Windows finisher runs before any GUI initialization, without
  the adjacent bootstrap DLL. The macOS finisher can restore only its own
  still-pinned, signed bundle following three explicit launch refusals.
  Uncertain startup, an active lease, a changed journal, a running dashboard
  or registered services prevent compensation.

## Release boundary

Both macOS candidate builders use the existing offline Cargo and immutable
product checks. The admitted builder (`scripts/build_native_host.sh`) links
SwiftUI, the Rust archive with physical evidence enabled, and the verified
frameworks. It stages the app without signing. The original bundle verifier
remains mandatory. The historical package configuration supplies version,
identifier and pinned signing inputs. The four localization resources are
data files. No frontend assets are copied into the executable or app bundle.

The earlier browser-based qualification scripts and UI history remain as
migration references. The Windows desktop workflow calls the native workflow
and retains the platform checks. Validate any remaining production scenarios
on installed, signed applications, including background automation, leak
protection and service recovery. The development lanes do not attest to a
released package.
