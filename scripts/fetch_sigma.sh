#!/usr/bin/env sh
# Fetch SigmaHQ at the commit pinned in data/sigma.lock (rules are not vendored).
set -eu
dest="${1:-.cache/sigma}"
repo=$(python3 -c "import json; print(json.load(open('data/sigma.lock'))['repo'])")
commit=$(python3 -c "import json; print(json.load(open('data/sigma.lock'))['commit'])")
if [ ! -d "$dest/.git" ]; then
    mkdir -p "$dest"
    git -C "$dest" init -q
    git -C "$dest" remote add origin "$repo"
fi
git -C "$dest" fetch -q --depth 1 origin "$commit"
git -C "$dest" -c advice.detachedHead=false checkout -q FETCH_HEAD
echo "SigmaHQ $(git -C "$dest" rev-parse --short HEAD) in $dest"
