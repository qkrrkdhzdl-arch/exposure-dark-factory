"""Optional browser smoke check against a running stage-2 service; requires Playwright."""
import sys
import json
import urllib.request
from playwright.sync_api import sync_playwright, expect

base = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:18349"
with sync_playwright() as playwright:
    browser = playwright.chromium.launch(headless=True)
    page = browser.new_page(viewport={"width": 1280, "height": 900})
    external = []
    page.on("request", lambda request: external.append(request.url) if not request.url.startswith(base) else None)
    page.goto(base + "/dashboard")
    expect(page.get_by_test_id("summary-day")).not_to_be_visible()
    page.get_by_test_id("dashboard-token").fill("ops")
    page.get_by_test_id("dashboard-open").click()
    expect(page.get_by_test_id("summary-day")).to_have_text("0")
    expect(page.get_by_test_id("exposures").locator(":scope > *")).to_have_count(50)
    page.get_by_test_id("exposures-ecosystem").select_option("heron")
    expect(page.get_by_test_id("exposures").locator(":scope > *")).to_have_count(0)
    page.get_by_test_id("dashboard-refresh").click()
    expect(page.get_by_test_id("summary-day")).to_be_visible()
    expect(page.get_by_test_id("exposures-ecosystem")).to_have_value("heron")
    page.get_by_test_id("dashboard-token").fill("team")
    page.get_by_test_id("dashboard-open").click()
    expect(page.get_by_test_id("dashboard-error")).to_be_visible()
    expect(page.get_by_test_id("summary-day")).not_to_be_visible()
    expect(page.get_by_test_id("exposures")).not_to_be_visible()
    page.set_viewport_size({"width": 390, "height": 844})
    assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")
    assert not external, external
    reset = {"teams": [], "deployments": [], "feed_token": "feed", "scanner_token": "scanner", "ops_token": " ops"}
    request = urllib.request.Request(base + "/_test/reset", data=json.dumps(reset).encode())
    assert urllib.request.urlopen(request).status == 204
    page.get_by_test_id("dashboard-token").fill(" ops")
    page.get_by_test_id("dashboard-open").click()
    expect(page.get_by_test_id("summary-day")).to_have_text("0")
    expect(page.get_by_test_id("dashboard-error")).not_to_be_visible()
    page.get_by_test_id("dashboard-refresh").click()
    expect(page.get_by_test_id("summary-day")).to_be_visible()
    expect(page.get_by_test_id("dashboard-token")).to_have_value(" ops")
    expect(page.get_by_test_id("exposures-ecosystem")).to_have_value("heron")
    page.get_by_test_id("dashboard-token").fill("ops")
    page.get_by_test_id("dashboard-open").click()
    expect(page.get_by_test_id("dashboard-error")).to_be_visible()
    expect(page.get_by_test_id("summary-day")).not_to_be_visible()
    browser.close()
print("DASHBOARD PASS: desktop/mobile, first 50, filter/refresh, exact leading-space token, wrong token hides fleet, same-host assets")
