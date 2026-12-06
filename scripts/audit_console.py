"""Route-level console audit: visit every authenticated screen, record console
errors, page errors and failed network requests. Read-only; writes JSON only.

Usage:  .venv/Scripts/python.exe scripts/audit_console.py <token-file> [out.json]
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

from playwright.sync_api import sync_playwright

BASE = "http://127.0.0.1:8000"
ROUTES = [
    "/", "/nexus", "/samples", "/samples/SMP-2026-000016", "/sandbox/live",
    "/malwaremind-lab", "/confidence", "/sentinel", "/news", "/threat-feed",
    "/urlhaus", "/threatfox", "/cases", "/cases/DFIR-2026-000001", "/yara",
    "/retro-hunt", "/settings", "/mfa", "/billing", "/organizations",
    "/onboarding", "/admin",
]

token = Path(sys.argv[1]).read_text().strip()
out_path = Path(sys.argv[2] if len(sys.argv) > 2 else "output/console_audit.json")
out_path.parent.mkdir(parents=True, exist_ok=True)

findings: list[dict] = []

with sync_playwright() as p:
    browser = p.chromium.launch(channel="msedge", headless=True)
    ctx = browser.new_context(viewport={"width": 1600, "height": 1000})
    ctx.add_init_script(
        "localStorage.setItem('smahg_token', %s);"
        "localStorage.setItem('smahg_user', %s);"
        % (json.dumps(token), json.dumps(json.dumps({"username": "smaHg_admin", "role": "SUPER_ADMIN"})))
    )
    page = ctx.new_page()
    bucket: dict = {}

    def on_console(msg):
        if msg.type in ("error", "warning"):
            bucket.setdefault("console", []).append(f"[{msg.type}] {msg.text}"[:400])

    def on_pageerror(err):
        bucket.setdefault("pageerror", []).append(str(err)[:400])

    def on_response(resp):
        if resp.status >= 400:
            bucket.setdefault("http", []).append(f"{resp.status} {resp.url}"[:300])

    page.on("console", on_console)
    page.on("pageerror", on_pageerror)
    page.on("response", on_response)

    for route in ROUTES:
        bucket = {}
        try:
            page.goto(BASE + route, wait_until="networkidle", timeout=45000)
        except Exception as exc:  # noqa: BLE001
            bucket.setdefault("nav", []).append(str(exc)[:300])
        page.wait_for_timeout(2200)
        title = ""
        try:
            title = page.locator("h1").first.inner_text(timeout=3000)
        except Exception:  # noqa: BLE001
            pass
        if bucket:
            findings.append({"route": route, "title": title, **bucket})
            print(f"[!] {route}")
            for k, v in bucket.items():
                for item in v[:6]:
                    print(f"     {k}: {item}")
        else:
            print(f"[ok] {route}  ({title})")

    browser.close()

out_path.write_text(json.dumps(findings, indent=2), encoding="utf-8")
print(f"\n{len(findings)} route(s) with findings -> {out_path}")
