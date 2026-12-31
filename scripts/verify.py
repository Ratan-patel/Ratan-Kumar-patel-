#!/usr/bin/env python3
"""Static security, accessibility, SEO, and asset verification for Ratan-Kumar-patel-."""

from __future__ import annotations

import json
import re
import sys
import xml.etree.ElementTree as ET
from datetime import UTC, datetime
from html.parser import HTMLParser
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CDNJS_PREFIX = "https://cdnjs.cloudflare.com/"
REQUIRED_JSONLD_KEYS = ("@context", "@type", "dateModified", "mainEntity")


class SiteParser(HTMLParser):
    """Collect structural, security, and accessibility facts from index.html."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.in_title = False
        self.title_text = ""
        self.in_script = False
        self.current_script_attrs: dict[str, str] = {}
        self.current_script_buf: list[str] = []
        self.inline_exec_scripts: list[str] = []
        self.jsonld_blocks: list[str] = []
        self.external_scripts: list[dict[str, str]] = []
        self.metas: list[dict[str, str]] = []
        self.links: list[dict[str, str]] = []
        self.anchors: list[dict[str, str]] = []
        self.ids: list[str] = []
        self.inline_handlers: list[str] = []
        self.inline_styles: list[str] = []
        self.tags_seen: set[str] = set()
        self.navs: list[dict[str, str]] = []
        self.mains: list[dict[str, str]] = []
        self.labels_for: set[str] = set()
        self.form_controls: list[dict[str, str]] = []
        self.progressbars: list[dict[str, str]] = []
        self.buttons: list[dict[str, str]] = []
        self.status_els: list[dict[str, str]] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag_l = tag.lower()
        attr_map = {k.lower(): (v if v is not None else "") for k, v in attrs}
        self.tags_seen.add(tag_l)

        if attr_map.get("id"):
            self.ids.append(attr_map["id"])

        for key, value in attr_map.items():
            if key.startswith("on"):
                self.inline_handlers.append(f"<{tag_l} {key}=...>")
            if key == "style":
                self.inline_styles.append(f"<{tag_l} style={value!r}>")

        if tag_l == "title":
            self.in_title = True
        elif tag_l == "meta":
            self.metas.append(attr_map)
        elif tag_l == "link":
            self.links.append(attr_map)
        elif tag_l == "a":
            self.anchors.append(attr_map)
        elif tag_l == "nav":
            self.navs.append(attr_map)
        elif tag_l == "main":
            self.mains.append(attr_map)
        elif tag_l == "label" and attr_map.get("for"):
            self.labels_for.add(attr_map["for"])
        elif tag_l in ("input", "textarea", "select"):
            self.form_controls.append({"tag": tag_l, **attr_map})
        elif tag_l == "button":
            self.buttons.append(attr_map)
        elif tag_l == "script":
            self.in_script = True
            self.current_script_attrs = attr_map
            self.current_script_buf = []
            if attr_map.get("src"):
                self.external_scripts.append(attr_map)

        if attr_map.get("role") == "progressbar":
            self.progressbars.append(attr_map)
        if attr_map.get("id") == "form-msg":
            self.status_els.append(attr_map)

    def handle_endtag(self, tag: str) -> None:
        tag_l = tag.lower()
        if tag_l == "title":
            self.in_title = False
        elif tag_l == "script" and self.in_script:
            body = "".join(self.current_script_buf).strip()
            stype = self.current_script_attrs.get("type", "").lower()
            src = self.current_script_attrs.get("src", "")
            if stype == "application/ld+json":
                self.jsonld_blocks.append(body)
            elif not src and body:
                self.inline_exec_scripts.append(body[:60])
            self.in_script = False
            self.current_script_attrs = {}
            self.current_script_buf = []

    def handle_data(self, data: str) -> None:
        if self.in_title:
            self.title_text += data
        if self.in_script:
            self.current_script_buf.append(data)


def parse_csp(csp_value: str) -> dict[str, list[str]]:
    """Parse a CSP policy string into directive -> source token lists."""
    directives: dict[str, list[str]] = {}
    for chunk in csp_value.split(";"):
        parts = chunk.strip().split()
        if not parts:
            continue
        directives[parts[0].lower()] = [token.lower() for token in parts[1:]]
    return directives


def check_security_txt(errors: list[str]) -> None:
    """Validate RFC 9116 .well-known/security.txt fields and expiry window."""
    sec_path = ROOT / ".well-known" / "security.txt"
    if not sec_path.is_file():
        errors.append("missing .well-known/security.txt")
        return

    fields: dict[str, list[str]] = {}
    for raw_line in sec_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if ":" not in line:
            errors.append(f"malformed security.txt line: {line}")
            continue
        key, value = line.split(":", 1)
        fields.setdefault(key.strip().lower(), []).append(value.strip())

    contacts = fields.get("contact", [])
    if not contacts or not any(c.startswith(("mailto:", "https://")) for c in contacts):
        errors.append("security.txt must include a valid mailto: or https:// Contact:")

    canonicals = fields.get("canonical", [])
    if not canonicals or not all(c.startswith("https://") for c in canonicals):
        errors.append("security.txt must include an HTTPS Canonical: URL")

    expires_list = fields.get("expires", [])
    if len(expires_list) != 1:
        errors.append("security.txt must contain exactly one Expires: line")
        return

    raw_exp = expires_list[0]
    try:
        parsed_exp = datetime.fromisoformat(raw_exp)
    except ValueError as exc:
        errors.append(f"security.txt invalid Expires timestamp {raw_exp!r}: {exc}")
        return

    if parsed_exp.tzinfo is None:
        errors.append("security.txt Expires must include timezone offset or Z")
        return

    now = datetime.now(UTC)
    delta_days = (parsed_exp - now).total_seconds() / 86400.0
    if delta_days <= 0:
        errors.append(f"security.txt Expires is in the past: {raw_exp}")
    elif delta_days > 365:
        errors.append(f"security.txt Expires exceeds 365 days ({delta_days:.1f}d): {raw_exp}")


def strip_css_comments_and_strings(css: str) -> str:
    """Remove CSS comments and quoted strings before checking brace balance."""
    pattern = re.compile(r"/\*.*?\*/|'(?:\\.|[^'\\])*'|\"(?:\\.|[^\"\\])*\"", re.DOTALL)
    return pattern.sub("", css)


def check_css(errors: list[str]) -> None:
    """Validate style.css brace balance and required accessibility/print rules."""
    css_path = ROOT / "style.css"
    if not css_path.is_file():
        errors.append("missing style.css")
        return

    raw_css = css_path.read_text(encoding="utf-8")
    cleaned = strip_css_comments_and_strings(raw_css)
    depth = 0
    for ch in cleaned:
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth < 0:
                errors.append("style.css has unmatched closing brace '}'")
                break
    if depth != 0:
        errors.append(f"style.css has unbalanced braces (net depth {depth})")

    for token in (":focus-visible", "prefers-reduced-motion", "@media print"):
        if not re.search(re.escape(token), raw_css, flags=re.IGNORECASE):
            errors.append(f"style.css missing required rule/feature: {token}")


def main() -> int:
    errors: list[str] = []

    if not (ROOT / ".nojekyll").is_file():
        errors.append("missing .nojekyll (required for .well-known/security.txt on GitHub Pages)")

    check_security_txt(errors)

    html_path = ROOT / "index.html"
    if not html_path.is_file():
        print("FAILED:\nmissing index.html")
        return 1

    html = html_path.read_text(encoding="utf-8")
    if len(re.findall(r"</html>", html, flags=re.IGNORECASE)) != 1:
        errors.append("index.html must contain exactly one closing </html> tag")
    if "9650053559" in html:
        errors.append("index.html contains stale phone number 9650053559")

    parser = SiteParser()
    parser.feed(html)

    if not parser.title_text.strip():
        errors.append("index.html missing non-empty <title>")

    meta_by_name = {m["name"].lower(): m.get("content", "") for m in parser.metas if "name" in m}
    meta_by_prop = {m["property"].lower(): m.get("content", "") for m in parser.metas if "property" in m}
    meta_by_equiv = {m["http-equiv"].lower(): m.get("content", "") for m in parser.metas if "http-equiv" in m}

    for required_meta in ("description", "viewport", "referrer", "twitter:card"):
        if not meta_by_name.get(required_meta):
            errors.append(f"index.html missing <meta name={required_meta!r}>")

    if not meta_by_prop.get("og:title"):
        errors.append("index.html missing <meta property='og:title'>")

    csp_raw = meta_by_equiv.get("content-security-policy", "")
    if not csp_raw:
        errors.append("index.html missing Content-Security-Policy meta tag")
    else:
        csp = parse_csp(csp_raw)
        for directive in ("default-src", "script-src", "style-src", "base-uri"):
            if directive not in csp:
                errors.append(f"CSP missing directive: {directive}")
        for directive in ("script-src", "style-src"):
            if "'unsafe-inline'" in csp.get(directive, []):
                errors.append(f"CSP {directive} must not allow 'unsafe-inline'")
        if "'unsafe-eval'" in csp.get("script-src", []):
            errors.append("CSP script-src must not allow 'unsafe-eval'")

    if parser.inline_handlers:
        errors.append(f"inline event handlers found: {', '.join(parser.inline_handlers)}")
    if parser.inline_styles:
        errors.append(f"inline style attributes found: {', '.join(parser.inline_styles)}")
    if parser.inline_exec_scripts:
        errors.append(f"inline executable <script> found: {', '.join(parser.inline_exec_scripts)}")

    app_js = ROOT / "app.js"
    if not app_js.is_file():
        errors.append("missing app.js")
    if not any(s.get("src") == "app.js" and "defer" in s for s in parser.external_scripts):
        errors.append("index.html must load app.js with defer attribute")

    canonical_url = ""
    has_svg_favicon = False
    for link in parser.links:
        rels = {r.lower() for r in link.get("rel", "").split()}
        href = link.get("href", "")
        if "canonical" in rels:
            canonical_url = href
        if "icon" in rels and link.get("type") == "image/svg+xml" and href.startswith("data:image/svg+xml,"):
            has_svg_favicon = True
        if "stylesheet" in rels and href.startswith(CDNJS_PREFIX):
            integrity = link.get("integrity", "")
            if not re.fullmatch(r"sha(?:384|512)-[A-Za-z0-9+/]+=*", integrity):
                errors.append(f"cdnjs stylesheet missing valid SHA-384/512 SRI: {href}")
            if link.get("crossorigin") != "anonymous":
                errors.append(f"cdnjs stylesheet missing crossorigin='anonymous': {href}")
            if link.get("referrerpolicy") != "no-referrer":
                errors.append(f"cdnjs stylesheet missing referrerpolicy='no-referrer': {href}")

    if not canonical_url:
        errors.append("index.html missing <link rel='canonical'>")
    elif meta_by_prop.get("og:url") and meta_by_prop["og:url"] != canonical_url:
        errors.append(f"og:url ({meta_by_prop['og:url']}) != canonical ({canonical_url})")

    if not has_svg_favicon:
        errors.append("index.html missing inline SVG data: favicon")

    seen_ids: set[str] = set()
    dup_ids: set[str] = set()
    for elem_id in parser.ids:
        if elem_id in seen_ids:
            dup_ids.add(elem_id)
        seen_ids.add(elem_id)
    if dup_ids:
        errors.append(f"duplicate id attributes found: {sorted(dup_ids)}")

    for anchor in parser.anchors:
        href = anchor.get("href", "")
        if anchor.get("target", "").lower() == "_blank":
            rel_tokens = {tok.lower() for tok in anchor.get("rel", "").split()}
            if "noopener" not in rel_tokens:
                errors.append(f"external link missing rel token 'noopener': {href}")
        if href.startswith("#") and len(href) > 1:
            target_id = href[1:]
            if target_id not in seen_ids:
                errors.append(f"broken internal anchor link: {href}")

    if "header" not in parser.tags_seen:
        errors.append("index.html missing <header> landmark")
    if not parser.mains:
        errors.append("index.html missing <main> landmark")
    if not any(n.get("aria-label", "").strip() for n in parser.navs):
        errors.append("index.html missing <nav aria-label='...'> landmark")

    main_id = parser.mains[0].get("id", "") if parser.mains else ""
    if not any(a.get("href") == f"#{main_id}" and "skip-link" in a.get("class", "").split() for a in parser.anchors):
        errors.append("index.html missing skip link targeting <main>")

    hamburger = next((b for b in parser.buttons if b.get("id") == "hamburger"), None)
    if hamburger is None:
        errors.append("index.html missing <button id='hamburger'>")
    else:
        if hamburger.get("type") != "button":
            errors.append("#hamburger must have type='button'")
        if "aria-expanded" not in hamburger:
            errors.append("#hamburger missing aria-expanded")
        controls = hamburger.get("aria-controls", "")
        if not controls or controls not in seen_ids:
            errors.append("#hamburger aria-controls must reference an existing element id")

    for ctrl in parser.form_controls:
        if ctrl["tag"] == "input" and ctrl.get("type", "text").lower() in ("hidden", "submit", "button"):
            continue
        cid = ctrl.get("id", "")
        if not cid or cid not in parser.labels_for:
            errors.append(f"form control missing associated <label for>: {ctrl}")

    if not parser.status_els:
        errors.append("index.html missing #form-msg status element")
    else:
        msg = parser.status_els[0]
        if msg.get("role") != "status" or msg.get("aria-live") != "polite":
            errors.append("#form-msg must have role='status' and aria-live='polite'")

    if len(parser.progressbars) < 6:
        errors.append(f"expected at least 6 role='progressbar' skill bars, found {len(parser.progressbars)}")
    for pb in parser.progressbars:
        for req_attr in ("aria-label", "aria-valuenow", "aria-valuemin", "aria-valuemax"):
            if not pb.get(req_attr, "").strip():
                errors.append(f"progressbar missing {req_attr}: {pb}")

    if not parser.jsonld_blocks:
        errors.append("index.html missing JSON-LD block")
    for block in parser.jsonld_blocks:
        try:
            data = json.loads(block)
        except json.JSONDecodeError as exc:
            errors.append(f"invalid JSON-LD: {exc}")
            continue
        for key in REQUIRED_JSONLD_KEYS:
            if key not in data:
                errors.append(f"JSON-LD missing required key: {key}")
        main_entity = data.get("mainEntity", {})
        if isinstance(main_entity, dict) and not main_entity.get("sameAs"):
            errors.append("JSON-LD mainEntity missing sameAs list")

    sitemap_path = ROOT / "sitemap.xml"
    robots_path = ROOT / "robots.txt"
    if not sitemap_path.is_file():
        errors.append("missing sitemap.xml")
    else:
        try:
            tree = ET.parse(sitemap_path)
            ns = {"sm": "http://www.sitemaps.org/schemas/sitemap/0.9"}
            locs = [el.text.strip() for el in tree.findall(".//sm:loc", ns) if el.text]
            if not locs:
                errors.append("sitemap.xml missing <loc> entries")
            elif canonical_url and canonical_url not in locs:
                errors.append(f"sitemap.xml does not contain canonical URL {canonical_url}")
            for lastmod in tree.findall(".//sm:lastmod", ns):
                if lastmod.text:
                    try:
                        datetime.fromisoformat(lastmod.text.strip())
                    except ValueError:
                        errors.append(f"sitemap.xml invalid <lastmod>: {lastmod.text}")
        except ET.ParseError as exc:
            errors.append(f"invalid sitemap.xml: {exc}")

    if not robots_path.is_file():
        errors.append("missing robots.txt")
    elif canonical_url:
        expected_sitemap = f"Sitemap: {canonical_url}sitemap.xml"
        robots_lines = [line.strip() for line in robots_path.read_text(encoding="utf-8").splitlines()]
        if expected_sitemap not in robots_lines:
            errors.append(f"robots.txt missing exact line {expected_sitemap!r}")

    check_css(errors)

    if errors:
        print("FAILED:\n" + "\n".join(f"- {err}" for err in errors))
        return 1
    print("Ratan-Kumar-patel- verification PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
