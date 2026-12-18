"""Turn the output of pairs.sh into tables. Usage: summarize.py OUTPUT_DIR OLD_DIR NEW_DIR

For each behaviour malcontent reports as added, the matched strings are compared
with what xray reported and with the bytes of the old file:

  reported  a matched string is exactly the value of an xray finding
  old text  every matched string is already in the old file, so no new text
  missed    a matched string is new in the file and xray did not report it
"""

import collections
import json
import pathlib
import sys

out, old_dir, new_dir = map(pathlib.Path, sys.argv[1:4])


def load(path):
    try:
        return json.loads(path.read_text())
    except (OSError, ValueError):
        return None


def behaviours(report):
    """(added, removed) behaviours of a malcontent diff."""
    added, removed = [], []
    for group in ("Added", "Removed", "Modified"):
        for file in (report["Diff"].get(group) or {}).values():
            for b in file.get("Behaviors") or []:
                (removed if b.get("DiffRemoved") else added).append(b)
    return added, removed


def classify(behaviour, values, old):
    strings = [s for s in behaviour.get("MatchStrings") or [] if s]
    if any(s in values for s in strings):
        return "reported"
    if all(s.encode() in old for s in strings):
        return "old text"
    return "missed"


print("| Library | xray | without noise removal | malcontent added (default) "
      "| malcontent added (all levels) | of those: reported / old text / missed |")
print("| --- | --- | --- | --- | --- | --- |")
totals = collections.Counter()
missed, kinds = [], collections.Counter()
for path in sorted(out.glob("*.filtered.json")):
    lib = path.name.removesuffix(".filtered.json")
    ours, raw = load(path), load(out / f"{lib}.raw.json")
    old = (old_dir / lib).read_bytes()
    values = [f["value"] for f in ours["findings"]]
    kinds.update(f["kind"] for f in ours["findings"])
    cells = [lib, len(values), len(raw["findings"])]
    default, everything = load(out / f"{lib}.mal.json"), load(out / f"{lib}.mal-all.json")
    cells.append(len(behaviours(default)[0]) if default else "failed")
    if everything:
        added = behaviours(everything)[0]
        found = collections.Counter()
        for b in added:
            verdict = classify(b, values, old)
            found[verdict] += 1
            if verdict == "missed":
                missed.append((lib, b["ID"], (b.get("MatchStrings") or [])[:3]))
        cells += [len(added), f'{found["reported"]} / {found["old text"]} / {found["missed"]}']
        totals.update(found)
        totals["all"] += len(added)
    else:
        cells += ["failed", "-"]
    totals["xray"] += len(values)
    totals["raw"] += len(raw["findings"])
    totals["default"] += len(behaviours(default)[0]) if default else 0
    print("| " + " | ".join(map(str, cells)) + " |")
print(f'| **Total** | {totals["xray"]} | {totals["raw"]} | {totals["default"]} | {totals["all"]} '
      f'| {totals["reported"]} / {totals["old text"]} / {totals["missed"]} |')
print("\nxray findings by kind:", dict(kinds.most_common()))
print("\nMissed by xray:")
for row in missed:
    print(" ", *row)
