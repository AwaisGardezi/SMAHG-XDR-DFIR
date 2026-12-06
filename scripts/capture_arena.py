"""Capture the AEGIS arena report screenshot from the running platform.

Uses the same token-injection approach as capture_screenshots.py: the token is
written into localStorage before the first navigation, so the console renders
authenticated without a login round trip. The most recent stress run is opened
from the history rail so the shot shows real persisted results.

Usage:  .venv/Scripts/python.exe scripts/capture_arena.py <token-file>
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

with sync_playwright() as p:
    browser = p.chromium.launch(channel="msedge", headless=True)
    ctx = browser.new_context(viewport={"width": 1680, "height": 1050}, device_scale_factor=1)
    ctx.add_init_script(
        "localStorage.setItem('smahg_token', %s);"
        "localStorage.setItem('smahg_user', %s);"
        % (json.dumps(token), json.dumps(json.dumps({"username": "smaHg_admin", "role": "SUPER_ADMIN"})))
    )
    page = ctx.new_page()
    errors: list[str] = []
    page.on("console", lambda m: errors.append(m.text[:200]) if m.type == "error" else None)

    page.goto(BASE + "/arena", wait_until="networkidle", timeout=60000)
    page.wait_for_timeout(2500)

    # Open the newest run in the history rail.
    opened = False
    for name in ("sample.apk", "7z.exe", "wannacry_sample.exe", "malware.zip"):
        button = page.get_by_role("button", name=name)
        if button.count():
            button.first.click()
            opened = True
            break
    if not opened:
        page.locator("ul > li > button").first.click()

    page.wait_for_timeout(3500)

    # The console scrolls inside <main>, not the window, so a full-page capture
    # would stop at the fold. Scroll the report header into view and frame it.
    page.set_viewport_size({"width": 1680, "height": 1280})
    page.evaluate(
        "const m=document.getElementById('main-content');"
        "if(m){m.scrollTo(0, 620);} else {window.scrollTo(0, 620);}"
    )
    page.wait_for_timeout(900)
    page.screenshot(path=str(OUT / "31-arena-report.png"), full_page=False)
    print(f"captured 31-arena-report.png (errors: {len(errors)})")
    for e in errors[:5]:
        print("  !", e)
    browser.close()
