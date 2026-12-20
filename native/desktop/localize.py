"""Merge the four desktop catalogs and reject incomplete native additions."""
import json
import sys
from pathlib import Path

source = Path(__file__).resolve().parent
target = Path(sys.argv[1])
rows = [line.split("\t") for line in (source / "messages.tsv").read_text(encoding="utf-8").splitlines()]
if any(len(row) != 4 or not all(row) for row in rows) or len(set(row[0] for row in rows)) != len(rows):
    raise ValueError("Invalid or duplicate desktop translations")
target.mkdir(parents=True, exist_ok=True)
for i, lang in enumerate(("en", "zh-Hans", "zh-Hant", "ja")):
    name = lang + ".json"
    data = json.loads((source.parents[1] / "apps/cfw-tauri-shell/ui/src/locales" / name).read_text(encoding="utf-8"))
    data.update({row[0]: row[i] for row in rows})
    (target / name).write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
