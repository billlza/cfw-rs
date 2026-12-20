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
  navigation restoration. Run `bash native/desktop/build-macos.sh` afterwards
  for a normal development host without UI test code. Both use a development
  identifier. They cannot operate the installed production services.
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
  drives the native profile editor, checks HTTP forwarding and listener
  release, verifies the original proxy state, and uninstalls the MSI. Run this
  lane only on an empty, disposable hosted worker. A green desktop job alone
  does not establish that the installed lane has passed.

## Release boundary

The existing release scripts, historical UI sources and browser-driven
qualification scenarios remain in the repository. They are outside the new
desktop build path. The old release workflows still need migration and
equivalent native scenarios, including upgrades, identity recovery, system
proxy and tunnel combinations, background automation and rollback. Neither
a standalone host nor development CI qualifies an installation for release.
