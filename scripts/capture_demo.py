"""Capture actual dashboard images locally, not generated mockups.

Start the analyst locally before running this script. Install Playwright and
its Chromium browser separately. Demo mode is synthetic, and the screenshot
retains its visible demo-data warning.
"""
import argparse
from pathlib import Path
from playwright.sync_api import sync_playwright

parser = argparse.ArgumentParser()
parser.add_argument("--url", default="http://127.0.0.1:8001")
args = parser.parse_args()
out = Path(__file__).resolve().parents[1] / "docs" / "screenshots"
out.mkdir(parents=True, exist_ok=True)
with sync_playwright() as p:
    browser = p.chromium.launch()
    for filename, viewport in [
        ("dashboard-desktop.png", {"width": 1440, "height": 1000}),
        ("dashboard-mobile.png", {"width": 390, "height": 844}),
    ]:
        page = browser.new_page(viewport=viewport, device_scale_factor=1)
        page.goto(args.url, wait_until="networkidle")
        page.wait_for_function("document.querySelector('#total').textContent === '21'")
        page.screenshot(path=str(out / filename), full_page=True)
        page.close()
    browser.close()
