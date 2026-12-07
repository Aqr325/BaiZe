#!/usr/bin/env python3
"""Build the embedded CISA KEV (Known Exploited Vulnerabilities) snapshot.

The output is committed so the agent binary carries a usable, offline CVE
library: in the托管 benchmark sandbox there is no network and no operator to
call /api/vuln-intel/sync, so vuln_lookup must still answer real CVE queries.
The live NVD/KEV/GHSA feed remains the freshness layer when the DB is populated.

CISA KEV is a work of the US Federal Government and is in the public domain.

Usage:
    python3 scripts/vulndb/build.py
"""

from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
import urllib.request
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DATA = ROOT / "vulndb" / "data"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
MAX_DESCRIPTION = 420


def fetch(url: str) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "artex-vulndb-build/1"})
    try:
        with urllib.request.urlopen(req, timeout=120) as resp:
            return resp.read()
    except Exception as exc:  # CISA sometimes 403s urllib's TLS fingerprint; curl works.
        curl = shutil.which("curl")
        if not curl:
            raise
        print(f"urllib fetch failed ({exc}); retrying with curl")
        out = subprocess.run(
            [curl, "-sS", "-m", "120", url], check=True, capture_output=True
        )
        return out.stdout


def clip(text: str, limit: int) -> tuple[str, bool]:
    text = " ".join((text or "").split())
    if len(text) <= limit:
        return text, False
    return text[: limit - 1].rstrip() + "…", True


def build(raw: bytes) -> dict:
    feed = json.loads(raw)
    entries = []
    for v in feed.get("vulnerabilities", []):
        desc, truncated = clip(v.get("shortDescription", ""), MAX_DESCRIPTION)
        cve = (v.get("cveID") or "").strip()
        if not cve:
            continue
        entries.append(
            {
                "id": cve,
                "name": (v.get("vulnerabilityName") or cve).strip(),
                "vendor": (v.get("vendorProject") or "").strip(),
                "product": (v.get("product") or "").strip(),
                "category": [x for x in (v.get("cwes") or []) if x],
                "status": (v.get("dateAdded") or "").strip(),
                "description": desc,
                "truncated": truncated,
                "url": "https://nvd.nist.gov/vuln/detail/" + cve,
                "ransomware": (v.get("knownRansomwareCampaignUse") or "").strip(),
            }
        )
    entries.sort(key=lambda e: e["id"])
    return {
        "source": "kev",
        "title": "CISA Known Exploited Vulnerabilities",
        "license": "Public Domain (work of the US Federal Government)",
        "license_url": "https://www.cisa.gov/privacy-policy",
        "source_url": KEV_URL,
        "retrieved_at": date.today().isoformat(),
        "sha256": hashlib.sha256(raw).hexdigest(),
        "feed_count": feed.get("count", len(entries)),
        "entries": entries,
    }


def main() -> int:
    DATA.mkdir(parents=True, exist_ok=True)
    raw = fetch(KEV_URL)
    pack = build(raw)
    out = DATA / "kev.json"
    out.write_text(json.dumps(pack, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"wrote {out}: {len(pack['entries'])} entries, {out.stat().st_size} bytes")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
