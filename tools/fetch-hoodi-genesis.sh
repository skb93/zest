#!/bin/sh
# Fetch the Hoodi EL genesis (eth-clients/hoodi metadata/genesis.json) into a directory
# (default /home/eth/zest-vectors/hoodi) and check it against the copy pinned in the repo
# (test/hoodi/genesis.json, sha256 below). The download is untrusted data: it is only
# accepted if its hash matches.
set -eu
dest=${1:-/home/eth/zest-vectors/hoodi}
want=f1cb023a971540f1502d9115d1c3d2aae7912422d312e073f6de828140640083
url=https://raw.githubusercontent.com/eth-clients/hoodi/main/metadata/genesis.json
mkdir -p "$dest"
curl -fsS -m 60 -o "$dest/genesis.json.tmp" "$url"
got=$(sha256sum "$dest/genesis.json.tmp" | cut -d' ' -f1)
if [ "$got" != "$want" ]; then
  echo "genesis.json sha256 $got != pinned $want (upstream changed? compare before trusting it)" >&2
  exit 1
fi
mv "$dest/genesis.json.tmp" "$dest/genesis.json"
echo "ok: $dest/genesis.json ($want)"
