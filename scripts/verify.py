#!/usr/bin/env python3
"""Static HTML, JSON-LD, and sitemap verification for Ratan-Kumar-patel-."""

import json
import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def main() -> int:
    errors = []
    html = (ROOT / "index.html").read_text(encoding="utf-8")
    for req in ("<title>", 'name="description"', 'name="viewport"', 'rel="canonical"'):
        if req not in html:
            errors.append(f"index.html missing {req}")
    for block in re.findall(r'<script[^>]+type=["\']application/ld\+json["\'][^>]*>(.*?)</script>', html, flags=re.S | re.I):
        try:
            json.loads(block)
        except json.JSONDecodeError as exc:
            errors.append(f"invalid JSON-LD: {exc}")
    for f in ("style.css", "robots.txt", "sitemap.xml"):
        if not (ROOT / f).is_file():
            errors.append(f"missing {f}")
    try:
        ET.parse(ROOT / "sitemap.xml")
    except ET.ParseError as exc:
        errors.append(f"invalid sitemap.xml: {exc}")
    if errors:
        print("FAILED:\n" + "\n".join(errors))
        return 1
    print("Ratan-Kumar-patel- verification PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
