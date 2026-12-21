"""Generate native localization resources from the shared desktop catalogs."""

import json
import re
import sys
from pathlib import Path

SOURCE = Path(__file__).resolve().parent
LANGUAGES = ("en", "zh-Hans", "zh-Hant", "ja")


def catalogs() -> list[dict[str, str]]:
    additions = (SOURCE / "messages.tsv").read_text(encoding="utf-8").splitlines()
    # Most captions use their English text as the lookup key. A stable
    # command or preference identifier has a separate, fifth column for
    # the key, before the four localized captions.
    rows: dict[str, list[str]] = {}
    for line in additions:
        fields = line.split("\t")
        key, labels = fields[0], fields[-len(LANGUAGES):]
        if len(fields) not in (4, 5) or not all(fields) or key in rows:
            raise ValueError("Incomplete or duplicate desktop translation")
        rows[key] = labels
    result = []
    for index, lang in enumerate(LANGUAGES):
        path = SOURCE.parents[1] / "apps/cfw-tauri-shell/ui/src/locales" / (lang + ".json")
        data = json.loads(path.read_text(encoding="utf-8"))
        data.update({key: labels[index] for key, labels in rows.items()})
        result.append(data)
    return result


def windows_header(catalog: list[dict[str, str]]) -> str:
    # Include only keys referenced by native code. Lookups operate on labels
    # chosen at compile time, never on profile names or other user input.
    keys: set[str] = set()
    for path in sorted((SOURCE / "windows").iterdir()):
        if path.suffix in (".cpp", ".inl"):
            # clang-format can split a single C++ label across adjacent literals.
            code = path.read_text(encoding="utf-8")
            for literal in re.findall(r'\btr\(\s*((?:L"[^"]+"\s*)+)\)', code):
                keys.add("".join(re.findall(r'L"([^"]+)"', literal)))

    def wide(value: str) -> str:
        if not value or "\0" in value:
            raise ValueError("Missing or invalid native label")
        return "L" + json.dumps(value, ensure_ascii=False)

    lines = [
        "// Generated from the desktop language resources.",
        "struct DesktopString { std::wstring_view key; const wchar_t *values[4]; };",
        "static constexpr DesktopString translations[] = {",
    ]
    for key in sorted(keys):
        values = ", ".join(wide(lang[key]) for lang in catalog)
        lines.append(f"    {{{wide(key)}, {{{values}}}}},")
    return "\n".join([*lines, "};", ""])


def main() -> None:
    target = Path(sys.argv[1])
    target.mkdir(parents=True, exist_ok=True)
    data = catalogs()
    if sys.argv[2:] == ["--windows"]:
        (target / "DesktopStrings.inc").write_text(windows_header(data), encoding="utf-8")
    elif len(sys.argv) == 2:
        for lang, strings in zip(LANGUAGES, data, strict=True):
            (target / (lang + ".json")).write_text(json.dumps(strings, ensure_ascii=False), encoding="utf-8")
    else:
        raise ValueError("Expected OUTPUT [--windows]")


if __name__ == "__main__":
    main()
