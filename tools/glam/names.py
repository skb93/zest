#!/usr/bin/env python3
"""Look up contract names on the public Blockscout API (no key), 1 request / 1.2 s.
usage: python3 -I names.py cache.json addr...   (cache avoids repeat lookups)"""
import json, sys, time, urllib.request, os

cache_path = sys.argv[1]
cache = json.load(open(cache_path)) if os.path.exists(cache_path) else {}
for a in sys.argv[2:]:
    a = a.lower()
    if a in cache:
        continue
    url = "https://eth.blockscout.com/api/v2/addresses/" + a
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "zest-research/0.1 (read-only)"})
        with urllib.request.urlopen(req, timeout=20) as r:
            j = json.load(r)
        impl = [(i.get("name"), i.get("address_hash") or i.get("address")) for i in (j.get("implementations") or [])]
        tags = [t.get("name") for t in ((j.get("metadata") or {}).get("tags") or [])]
        tok = j.get("token") or {}
        cache[a] = {"name": j.get("name"), "verified": j.get("is_verified"), "impl": impl, "tags": tags,
                    "token": (tok.get("symbol"), tok.get("name")) if tok else None, "ens": j.get("ens_domain_name")}
    except Exception as e:
        cache[a] = {"error": str(e)[:100]}
    print(a, cache[a], flush=True)
    json.dump(cache, open(cache_path, "w"))
    time.sleep(1.2)
