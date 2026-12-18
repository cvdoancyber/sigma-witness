"""Copy the campaign of a CI artifact (campaign.zip of the "campaign" job) into results/campaign.

Usage: python3 scripts/import_campaign.py campaign.zip results/campaign
Only the per-variant campaign files are taken (no raw sensor output); the kernel is printed.
"""

import json
import shutil
import sys
import zipfile
from pathlib import Path, PurePosixPath

WANTED = {"campaign.json", "audit.jsonl", "ebpf.jsonl", "truth.json"}


def main(src: str, dst: str) -> None:
    out = Path(dst)
    with zipfile.ZipFile(src) as z:
        names = [n for n in z.namelist() if not n.endswith("/")]
        root = next(PurePosixPath(n).parent for n in names if PurePosixPath(n).name == "campaign.json")
        picked = []
        for n in names:
            rel = PurePosixPath(n).relative_to(root) if PurePosixPath(n).is_relative_to(root) else None
            if rel is None or rel.parts[0] == "raw" or rel.name not in WANTED or ".." in rel.parts:
                continue
            picked.append((n, rel))
        if out.exists():
            shutil.rmtree(out)
        for n, rel in picked:
            target = out.joinpath(*rel.parts)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(z.read(n))
    meta = json.loads((out / "campaign.json").read_text())
    print(f"{len(picked)} files -> {out}  ({meta['kernel']}, {meta['witnesses']} witnesses, "
          f"variants: {', '.join(meta['variants'])})")


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    main(sys.argv[1], sys.argv[2])
