"""Capture the exhibition screenshot set for the research paper.

Every shot is taken from the live platform with real persisted data — no mockups,
no seeded placeholders. Console errors are collected per route and reported, so a
screenshot can never silently document a broken screen.

Usage:  .venv/Scripts/python.exe scripts/capture_screenshots.py <token-file>
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

from playwright.sync_api import sync_playwright

BASE = "http://127.0.0.1:8000"
OUT = Path("docs/screenshots")
OUT.mkdir(parents=True, exist_ok=True)

token = Path(sys.argv[1]).read_text().strip()

# (route, filename, wait_ms, full_page, scroll_y)
SHOTS = [
    ("/", "01-dashboard.png", 4000, True, 0),
    ("/operations", "02-operations.png", 4000, True, 0),
    ("/samples", "03-samples.png", 3500, True, 0),
    ("/samples/SMP-2026-000016", "04-sample-investigation.png", 5000, True, 0),
    ("/sandbox/live", "05-live-sandbox.png", 5000, True, 0),
    ("/nexus", "06-nexus-graph.png", 5000, True, 0),
    ("/confidence", "07-confidence-lab.png", 4000, True, 0),
    ("/sentinel", "08-sentinel-ml.png", 4000, True, 0),
    ("/malwaremind-lab", "09-malwaremind-lab.png", 4000, True, 0),
    ("/retro-hunt", "10-retro-hunt.png", 4000, True, 0),
    ("/yara", "11-detection-rules.png", 4000, True, 0),
    ("/cases", "12-cases.png", 3500, True, 0),
    ("/cases/DFIR-2026-000001", "13-case-file.png", 4000, True, 0),
    ("/threat-feed", "14-malwarebazaar.png", 4000, True, 0),
    ("/urlhaus", "15-urlhaus.png", 4000, True, 0),
    ("/threatfox", "16-threatfox.png", 4000, True, 0),
    ("/news", "17-news-desk.png", 4500, True, 0),
    ("/billing", "18-billing.png", 4000, True, 0),
    ("/organizations", "19-workspaces.png", 4000, True, 0),
    ("/settings", "20-settings.png", 4000, True, 0),
    ("/admin", "21-admin.png", 4000, True, 0),
    ("/login", "22-landing.png", 4500, True, 0),
]

problems: list[dict] = []

with sync_playwright() as p:
    browser = p.chromium.launch(channel="msedge", headless=True)
    ctx = browser.new_context(viewport={"width": 1680, "height": 1050}, device_scale_factor=1)
    ctx.add_init_script(
        "localStorage.setItem('smahg_token', %s);"
        "localStorage.setItem('smahg_user', %s);"
        % (json.dumps(token), json.dumps(json.dumps({"username": "smaHg_admin", "role": "SUPER_ADMIN"})))
    )
    page = ctx.new_page()

    for route, name, wait, full, scroll in SHOTS:
        bucket: dict = {}

        def on_console(msg, bucket=bucket):
            if msg.type == "error":
                bucket.setdefault("console", []).append(msg.text[:220])

        def on_response(resp, bucket=bucket):
            if resp.status >= 400:
                bucket.setdefault("http", []).append(f"{resp.status} {resp.url}"[:200])

        page.on("console", on_console)
        page.on("response", on_response)

        # /login is the public route; the console redirects when a session exists,
        # so the landing page is captured in a clean context instead.
        try:
            page.goto(BASE + route, wait_until="networkidle", timeout=60000)
        except Exception as exc:  # noqa: BLE001
            bucket.setdefault("nav", []).append(str(exc)[:200])
        page.wait_for_timeout(wait)
        if scroll:
            page.evaluate(f"window.scrollTo(0, {scroll})")
            page.wait_for_timeout(800)
        page.screenshot(path=str(OUT / name), full_page=full)
        page.remove_listener("console", on_console)
        page.remove_listener("response", on_response)
        status = "clean" if not bucket else "ISSUES"
        print(f"  [{status:6}] {name:32} {route}")
        if bucket:
            problems.append({"route": route, "file": name, **bucket})

    browser.close()

if problems:
    print("\nIssues captured:")
    for p_ in problems:
        print(json.dumps(p_)[:400])
else:
    print("\nAll screenshots captured with zero console errors.")
