"""Split the shared site dir into one sample root per listed package, from the RECORD files. Runs no package code."""
import csv
import json
import re
import sys
from pathlib import Path
site, samples, listing = map(Path, sys.argv[1:4])
norm = lambda n: re.sub(r"[-_.]+", "-", n).lower()
dists = {}
for d in site.glob("*.dist-info"):
    meta = (d / "METADATA").read_text(errors="replace")
    name = re.search(r"^Name: (.+)$", meta, re.M)[1].strip()
    ver = re.search(r"^Version: (.+)$", meta, re.M)[1].strip()
    dists[norm(name)] = (d, ver)
versions = {}
for want in listing.read_text().split():
    want = want.partition("==")[0]
    if norm(want) not in dists:
        sys.exit(f"not installed: {want}")
    d, ver = dists[norm(want)]
    versions[want] = ver
    for row in csv.reader((d / "RECORD").open()):
        src = (site / row[0])
        if not src.resolve().is_relative_to(site.resolve()) or not src.is_file():
            continue
        dst = samples / want / row[0]
        dst.parent.mkdir(parents=True, exist_ok=True)
        try:
            dst.hardlink_to(src)
        except FileExistsError:
            pass
(samples.parent / "labels.json").write_text(json.dumps(dict.fromkeys(versions, "clean")))
print(len(versions), "packages")
