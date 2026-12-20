# Native desktop development

## Architecture

The macOS executable hosts SwiftUI in an AppKit window. The Windows executable
uses C++/WinRT and WinUI 3. Each links the Rust static library built from
`apps/cfw-tauri-shell`. The historical package name is retained for workspace
and release tooling. The library runs in process. There is no listening UI
server, HTML renderer, WebView control, or JavaScript command bridge.

`include/cfw.h` defines the two entry points. The application owns the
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

## Build and check

Run commands from the repository root. Use the pinned Rust toolchain.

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

## Release boundary

Both macOS candidate builders use the existing offline Cargo and immutable
product checks. The admitted builder (`scripts/build_native_host.sh`) links
SwiftUI, the Rust archive with physical evidence enabled, and the verified
frameworks. It stages the app without signing. The original bundle verifier
remains mandatory. The historical package configuration supplies version,
identifier and pinned signing inputs. The four localization resources are
data files. No frontend assets are copied into the executable or app bundle.

The earlier browser-based qualification scripts and UI history remain as
migration references. The old Windows desktop qualification workflow still
targets the previous shell. It needs native counterparts for its full set
of scenarios, including upgrades, service recovery, background automation,
leak protection and rollback. Development checks do not constitute release
qualification on either platform.
