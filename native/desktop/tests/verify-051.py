"""Check the 0.5.1 command and event inventory against the native sources.

This deliberately checks wiring, not equivalence of behaviour. The optional
CSV carries source line numbers so every mapping can be reviewed separately.
No client or executable loads the old frontend.
"""
import csv
import hashlib
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[3]
UI = ROOT / "native/desktop"
RUST = ROOT / "apps/cfw-tauri-shell/src"
REFERENCE = "7a3ba4f18eaa50a1e8601b042a7b6b151ca9e375"
SOURCE = "apps/cfw-tauri-shell/ui/src/ipc.js"
DIGEST = "eedb44cb32ece6d055d033161b232c25e4b50d8c3276b86e474d951f4f2b84e5"
MAC_ONLY = {
    "acknowledge_migration_handoff_renderer_ready", "begin_migration_handoff",
    "disable_service_mode", "legacy_retirement_status", "prepare_legacy_cutover",
    "recover_legacy_cutover", "recover_installation_identity", "restart_after_identity_recovery",
}
# A native view owns its entire lifetime, including focus, updates and dismissal.
OVERLAYS = {
    "runtime_settings": ("struct NetworkForm:", "void Shell::networkForm("),
    "general_switch": ("struct EngineToggle:", "ToggleSwitch toggle("),
    "prompt_dialog": (".confirmationDialog(", "void Shell::present("),
    "window_glass": ("struct DesktopView:", "workspaceFrame.Background("),
    "profile_menu": (".contextMenu { profileActions", "void Shell::profileActions("),
}
NATIVE = {
    "reload_dashboard": ("func refresh() async", "void Shell::refresh()"),
    "current_platform_design": ('window.title = "Clash for Mac"', 'L"Clash for Windows"'),
    "open_page": ("func navigate(_ next:", "void Shell::navigate("),
    "refresh_tray_menu": ('case "tray":', "void Shell::showTray("),
    "tauri://drag-drop": (".dropDestination(for: URL.self)", "root.Drop("),
    "profile_credential_requirements": ('"profile_credential_presence"', '"profile_credential_presence"'),
}


def location(files: dict[Path, str], needle: str) -> str:
    for path, text in files.items():
        for i, line in enumerate(text.splitlines(), 1):
            if needle in line and not line.strip().startswith(("//", "/*")):
                return f"{path.relative_to(ROOT).as_posix()}:{i}"
    raise ValueError(f"Missing native binding {needle!r} under {next(iter(files)).parent}")


def binding(name: str, platform: int, files: dict[Path, str]) -> str:
    if platform and name in MAC_ONLY:
        return "不适用（Mac 旧服务交接或安装身份）"
    if "_native_" in name:
        key = next(k for k in OVERLAYS if "_native_" + k in name)
        return location(files, OVERLAYS[key][platform])
    if name in NATIVE:
        return location(files, NATIVE[name][platform])
    if name in ("update_proxy_provider", "update_rule_provider"):
        return location(files, ('"update_" + kind + "_provider"', 'L"update_" + kind + L"_provider"')[platform])
    if not platform and name in ("import_profile_url", "import_profile_text"):
        return location(files, '"import_profile_" + kind')
    if not platform and name in ("stop_log_stream", "stop_connections_stream"):
        return location(files, '"stop_" + suffix')
    return location(files, '"' + name + '"')


def audit(previous: Path) -> list[list[str]]:
    raw = subprocess.check_output(["git", "show", REFERENCE + ":" + SOURCE], cwd=previous)
    if hashlib.sha256(raw).hexdigest() != DIGEST:
        raise ValueError("The reference IPC file differs from the fixed 0.5.1 tag")
    names = re.findall(r'^  "([^"]+)",$', raw.decode(), re.M)
    if len(names) != 115 or len(set(names)) != len(names):
        raise ValueError("Reference must include every command and event exactly once")
    clients = [{p: p.read_text(encoding="utf-8") for p in sorted((UI / target).iterdir())
                if p.suffix in (".swift", ".cpp", ".inl")}
               for target in ("macos", "windows")]
    router = {RUST / "router.rs": (RUST / "router.rs").read_text(encoding="utf-8")}
    rows = []
    for name in names:
        kind = "命令"
        if "_native_" in name:
            kind = "原生视图生命周期"
            backend = "原生控件管理显示、焦点和关闭"
        elif "://" in name:
            kind = "事件"
            backend = "系统文件拖入" if name in NATIVE else "Rust 事件"
        else:
            backend = location(router, f'"{name}" =>')
        mac, win = [binding(name, i, files) for i, files in enumerate(clients)]
        rows.append([name, kind, backend, mac, win])
    return rows


if __name__ == "__main__":
    result = audit(Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT)
    if len(sys.argv) > 2:
        with Path(sys.argv[2]).open("w", encoding="utf-8-sig", newline="") as output:
            writer = csv.writer(output)
            writer.writerow(["0.5.1 标识", "类别", "0.6.0 分派或替代方式", "Mac 源码位置", "Windows 源码位置"])
            writer.writerows(result)
    print(f"Mapped {len(result)} legacy bindings. Source coverage only, not runtime proof.")
