"""Independently check the native Windows receipts before retaining the MSI.

Inputs are UTF-8 JSON lines emitted by the disposable fixtures. No engine
configuration, controller header, credential, user directory or SSID belongs
in these artifacts.
"""
from collections import Counter
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import re
import sys
from uuid import UUID


ACTIONS = ("A", "B", "global", "blocked")
PROTOCOLS = ("connect", "socks5")
ROLES = ["prior", "late", *(f"{p}{i}" for i in range(5) for p in PROTOCOLS), "postack"]
BATCHES = {"race": ACTIONS, "03overlap": ACTIONS[:3], "04overlap": ("blocked",)}


def require(ok, detail):
    if not ok:
        raise ValueError(detail)


def unique(items):
    require(len(dict(items)) == len(items), "duplicate JSON field")
    return dict(items)


def read(folder, name, fields, keys):
    path = folder / f"{name}.jsonl"
    expected = set(keys)
    seen = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        row = json.loads(line, object_pairs_hook=unique)
        key = tuple(row[f] for f in fields.split())
        require(key in expected and key not in seen, f"{name}: duplicate or unknown {key}")
        seen[key] = row
    require(len(seen) == len(expected), f"{name}: missing {len(expected) - len(seen)} rows")
    return seen


def check_group(row, ids, totals):
    action = row["action"]
    prior, fresh = ("B", "A") if action == "A" else ("A", "B")
    enabled = row["round"] % 4 != 3
    before = row["round"] == 16
    after = row["round"] == 17
    window = "before" if before else "after" if after else "race"
    key = (row["batch"], row["round"], action)
    require((row["old"], row["new"]) == (prior, fresh), key)
    require(row["enabled"] is enabled and row["window"] == window, key)
    require(row["save_error"] is (action == "blocked"), key)
    require(row["saved"] == (prior if action in ("global", "blocked") else fresh), key)
    require(row["final_saved"] == (prior if action == "global" else fresh), key)
    require(row["receipt"].isdigit() and int(row["receipt"]) > 0, key)
    require(0 < row["reply_us"] <= row["cleanup_us"], key)
    flows = row["flows"]
    require([f["role"] for f in flows] == ROLES, key)
    require(len({int(f["port"]) for f in flows}) == 13, key)
    require(any(f["timing_us"][0] < row["reply_us"] for f in flows[2:12]), key)
    for i, f in enumerate(flows):
        fid = UUID(f["id"])
        require(fid.int and fid not in ids and f["start"], key)
        ids.add(fid)
        require(f["protocol"] == PROTOCOLS[i % 2], key)
        peer = f["peer"]
        require(peer in (prior, fresh), key)
        global_flow = action == "global" and peer == fresh
        require(f["chain"] == [peer, "GlobalChoice" if global_flow else "Group"], key)
        rule = "clash_mode=Global => route(GlobalChoice)" if global_flow else "final"
        require(f["rule"] == rule, key)
        if i < 2:
            require(peer == prior, key)
        else:
            issued, done = f["timing_us"]
            require(0 <= issued <= done <= row["cleanup_us"], key)
            if i == 12:
                require(peer == fresh and issued >= row["reply_us"], key)
            elif window != "race":
                require(done <= row["reply_us"] and peer == (prior if before else fresh), key)
            if i != 12:
                route = "old" if peer == prior else "new"
                totals[f"{action}-{window}-{route}"] += 1
                if issued < row["reply_us"]:
                    totals["initiated_before_reply"] += 1
        close = enabled and peer == prior
        retry = action == "blocked" and not close
        require(f["closed"] is close and f["reused"] is not close and f["retried"] is retry, key)
        totals["retry_survivors"] += int(retry)
        totals["closed" if close else "preserved" if enabled else "preference_off"] += 1


def overlaps(folder):
    keys = ((name, n, a) for name, actions in BATCHES.items() for n, a in product(range(16), actions))
    rows = read(folder, "overlaps", "batch round action", keys)
    ids, totals = set(), Counter()
    for row in rows.values():
        check_group(row, ids, totals)
    require(len(ids) == 1664 and totals["preference_off"] == 416, "incomplete sockets")
    totals.update(groups=len(rows), sockets=len(ids))
    edges = read(folder, "boundaries", "batch round action",
                 ((name, n, a) for name, actions in BATCHES.items() for n, a in product((16, 17), actions)))
    controls = Counter()
    for row in edges.values():
        check_group(row, ids, controls)
    require(len(ids) == 1872 and controls["preference_off"] == 0, "incomplete timing controls")
    for action in ACTIONS:
        for phase, expected in (("before", "old"), ("after", "new")):
            require(controls[f"{action}-{phase}-{expected}"] == 20, "timing coverage incomplete")
    controls.update(groups=len(edges), sockets=len(ids) - totals["sockets"])
    return dict(sorted(totals.items())), dict(sorted(controls.items()))


def timing(folder):
    keys = ((phase, n, p, a) for phase, count in (("before", 6), ("after", 11))
            for n, p, a in product(range(count), PROTOCOLS, ACTIONS))
    rows = read(folder, "timing", "phase round protocol action", keys)
    for (phase, n, _, action), r in rows.items():
        a, b = ("B", "A") if action == "A" else ("A", "B")
        before = phase == "before"
        padding = ([0]*3+[1]*3 if before else [0]*6+[1, 2, 4, 8, 24])[n]
        require(r["padding_ms"] == padding, "wrong delay")
        require(r["prior"] == a and r["post"] == r["fresh"] == b, "bad timing control")
        require(r["during"] == (a if before else b) and r["inflight_closed"] is before, "wrong timed exit")
    return len(rows)


def callbacks(folder):
    cases = ("same same-mode rejected changed off reverse new-mode mode-same-exit paused "
             "stream-late list-empty off-after many cut-guards save-error save-off").split()
    rows = read(folder, "callbacks", "case round protocol", product(cases, range(3), PROTOCOLS))
    for (case, _, _), r in rows.items():
        close = case in {"changed", "reverse", "new-mode", "mode-same-exit", "many", "cut-guards", "save-error"}
        new = "A" if case in {"same", "same-mode", "rejected", "reverse", "mode-same-exit"} else "B"
        require(r["old"] == (18 if case == "many" else 4) and r["retained_new"] == r["new"] == 2, case)
        require(r["changed"] is (case not in ("same", "same-mode", "rejected")), case)
        require(r["cleanup"] is close and r["retry"] is case.startswith("save-"), case)
        require(r["post"] == new and r["saved"] == ("A" if case == "new-mode" else new), case)
    return len(rows)


def writes(folder):
    names = "same rejected keep close back fail-save fail-keep mode-global mode-direct mode-same".split()
    rows = read(folder, "writes", "case round protocol", product(names, range(3), PROTOCOLS))
    commits = set()
    for (case, _, _), r in rows.items():
        close = case in {"close", "back", "fail-save", "mode-global", "mode-direct"}
        old = "B" if case == "back" else "A"
        new = "D" if case == "mode-direct" else "A" if case in ("back", "same", "mode-same", "rejected") else "B"
        require(r["cleanup"] is close and len(r["receipts"]) == 5, case)
        for i, item in enumerate(r["receipts"]):
            require(item["position"] == i and item["peer"] == ("A", old, old, new, new)[i], case)
            retired = close and (i in (1, 2) or (i == 0 and case.startswith("mode-")))
            require(item["ack"] is not retired, case)
            digest = item["body_sha256"]
            require(re.fullmatch("[a-f0-9]{64}", digest) and digest not in commits, case)
            commits.add(digest)
    return len(commits)


def direct(folder):
    rows = read(folder, "direct", "round protocol", product(range(3), PROTOCOLS))
    commits = {item["body_sha256"] for line in (folder/"writes.jsonl").read_text().splitlines()
               for item in json.loads(line, object_pairs_hook=unique)["receipts"]}
    prior = len(commits)
    for (_, transport), row in rows.items():
        c, w = row["callback"], row["write"]
        require(c["case"] == "mode-same-exit" and w["case"] == "mode-direct", "Direct cases")
        require(c["protocol"] == w["protocol"] == transport, "Direct transport")
        require(c["changed"] is True and c["cleanup"] is True and w["cleanup"] is True, "Direct cleanup")
        require(c["old"] == 4 and c["new"] == c["retained_new"] == 2 and not c["retry"]
                and c["post"] == c["saved"] == "A", "Direct same-exit flows")
        require(len(w["receipts"]) == 5, "Direct commit count")
        for i, item in enumerate(w["receipts"]):
            require(item["position"] == i and item["peer"] == "A" and item["ack"] is (i >= 3),
                    "Direct pending write")
            digest = item["body_sha256"]
            require(re.fullmatch("[a-f0-9]{64}", digest) and digest not in commits, "Direct duplicate commit")
            commits.add(digest)
    return {"callbacks": len(rows), "commits": len(commits) - prior}


def process_routes(folder):
    by_exit = {
        "ABP": "exact drive latin_ascii accent greek_folder all_upper priority",
        "BBP": "name_exact name_latin_ascii name_accent",
        "PPB": "decomposed", "APB": "distinct_paths",
        "PPP": "missing_folder near_name literal_meta",
        "AB"*5: "process_path_exact process_path_alias process_name_exact process_name_alias",
    }
    policies = {p: result for result, names in by_exit.items() for p in names.split()}
    keys = ((p, f, t, i) for p, exits in policies.items()
            for f, t, i in product(("CLASH", "JSON"), ("HTTP", "CONNECT"), range(len(exits))))
    rows = read(folder, "process", "policy format protocol slot", keys)
    for (policy, _, _, slot), r in rows.items():
        require(r["peer"] == policies[policy][slot] and (r["uploaded"], r["downloaded"]) == (81, 157), policy)
    require(len({r["image"] for r in rows.values()}) == 13, "missing distinct Windows images")
    require({r["request"] for r in rows.values()} == set(range(2, 342)), "missing process request")
    return len(rows)


def profiles(folder):
    catalog = {"single": "none target_digest", "valid": "none target_document peer_digest peer_document",
               "legacy": "none target_digest target_document peer_digest peer_document"}
    keys = ((s, c, n) for s, cases in catalog.items() for c, n in product(cases.split(), range(3)))
    cat = read(folder, "catalog", "setup change round", keys)
    for (setup, change, _), row in cat.items():
        require(row["bound"] is (change == "none"), change)
        require(row["cleanup"] is (change == "none" and setup != "legacy"), change)

    accepted = set("in_flight legacy_later legacy_peer legacy_renamed normal rename valid_peer".split())
    denied = set("body corrupt damage_legacy_digest damage_legacy_doc damage_target duplicate gone legacy_replaced reference reimport".split())
    creds = read(folder, "credentials", "case round", product(accepted | denied, range(3)))
    for (case, _), row in creds.items():
        require(row["accepted"] is (case in accepted) and row["reopened"] is True, case)
        require(row["other_audiences_present"] is False, case)
        require(row["cleanup"] is (not case.startswith(("legacy_", "damage_")) and case != "corrupt"), case)

    edits = ("fresh clear rename rename_clear locked bad_url source unset same_goal body switch unrelated "
             "deleted recreated identical wrong_revision extra missing_revision combined combined_clear spaced "
             "spaced_clear chosen chosen_clear missing_name_revision conflict conflict_clear echo_idempotent "
             "echo_clear_idempotent").split()
    rejected = set(("locked bad_url source unset body deleted recreated wrong_revision extra missing_revision "
                    "missing_name_revision conflict conflict_clear").split())
    meta = read(folder, "editing", "case round", product(edits, range(3)))
    for (case, _), row in meta.items():
        require(row["accepted"] is (case not in rejected) and row["second_writer"] is (case in edits[18:]), case)
    return len(cat), len(creds), len(meta)


def audit(folder):
    cat, creds, edits = profiles(folder)
    counts = {"callbacks": callbacks(folder), "timing": timing(folder), "writes": writes(folder),
              "process": process_routes(folder), "catalog": cat, "credentials": creds, "editing": edits}
    require(tuple(counts.values()) == (96, 136, 300, 340, 33, 51, 87), "incomplete Windows matrix")
    counts["overlaps"], counts["boundaries"] = overlaps(folder)
    counts["direct"] = direct(folder)
    return counts


def main():
    folder, source, msi, engine = sys.argv[1:]
    require(re.fullmatch("[0-9a-f]{40}", source), "invalid source")
    require(all(re.fullmatch("[0-9a-f]{64}", digest) for digest in (msi, engine)), "invalid package identities")
    root = Path(folder)
    names = {f"{n}.jsonl" for n in "overlaps boundaries callbacks timing writes direct process catalog credentials editing".split()}
    require({p.name for p in root.iterdir()} == names, "unexpected or missing evidence")
    hashes = {name: sha256((root/name).read_bytes()).hexdigest() for name in sorted(names)}
    counts = audit(root)
    with (root/"summary.json").open("x", encoding="utf-8") as f:
        json.dump(dict(source=source, msi=msi, engine=engine, files=hashes, counts=counts), f, indent=2)
    print(f"Verified native Windows receipts {source} {counts}")


if __name__ == "__main__":
    main()
