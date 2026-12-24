"""Optional offline browser check. Requires Playwright and a local browser engine."""
import argparse
from collections import Counter
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from unittest.mock import patch
from urllib.parse import urlsplit

from playwright.sync_api import sync_playwright

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from panel import app as panel


def check(browser):
    client = panel.app.test_client()
    counts = Counter()
    errors = []
    fixtures = {
        '/api/stats': dict(cpu_pct=25, mem_pct=50, mem_used=2**30, mem_total=2**31,
                           disk_pct=30, disk_used=300, disk_total=1000, wg_status='DOWN',
                           xray_status='ACTIVE', traffic=[[5, 2, 1], [10, 4, 1]]),
        '/api/xray/logs': dict(success=True, logs='One\nTwo'),
        '/api/system/info': dict(success=True, info={'disk_pct': '30%'}),
        '/api/server/services': dict(success=True, services={'xray': 'active'}),
        '/api/isbtv/logs': dict(success=True, logs=[]),
        '/api/isbtv/status': dict(success=True, service='active', running=True),
    }

    def handle(route):
        req = route.request
        url = urlsplit(req.url)
        path = url.path
        assert url.netloc == 'localhost', 'Unexpected external resource'
        counts[path] += 1
        if path in fixtures:
            route.fulfill(json=fixtures[path])
            return
        assert path.startswith('/static/') or path in (
            '/login', '/dashboard', '/api/inbounds', '/api/quick-create',
            '/api/clients/1/link', '/api/speedtest/status', '/api/settings')
        with client.open(path, query_string=url.query, method=req.method, data=req.post_data,
                         content_type=req.headers.get('content-type')) as response:
            route.fulfill(status=response.status_code, content_type=response.content_type,
                          body=response.data)

    page = browser.new_page(reduced_motion='reduce')
    page.set_default_timeout(5000)
    page.on('pageerror', lambda error: errors.append(str(error)))
    page.route('**/*', handle)
    page.goto('http://localhost/login')
    page.fill('[name=password]', 'local')
    page.click('#reveal')
    assert page.get_attribute('#password', 'type') == 'text'
    assert client.post('/login', data={'username': 'admin', 'password': 'admin'}).status_code == 302
    page.goto('http://localhost/dashboard')
    page.wait_for_selector('#trafficChart path')
    assert page.text_content('#statMemDetail') == '1 GiB / 2 GiB'
    assert counts['/api/stats'] == 1
    assert not counts['/static/vendor/qrcode.min.js']
    page.click('button[aria-label="Quick Create"]')
    assert page.input_value('#qcProfile') == 'standard'
    assert page.is_disabled('#qcProfile option[value=throughput]')
    page.fill('#qcPort', '70000')
    page.click('#qcBtn')
    assert not counts['/api/quick-create']
    page.fill('#qcPort', '443')
    page.fill('#qcEmail', "O'Hara <Lab>")
    page.click('#qcBtn')
    page.wait_for_selector('#qrContainer svg')
    page.keyboard.press('Escape')
    page.click('[data-tab=inbounds]')
    page.wait_for_selector('.client-row')
    page.fill('#inboundSearch', 'missing')
    assert page.locator('.client-row').count() == 0
    page.fill('#inboundSearch', 'lab')
    assert page.text_content('.client-info strong') == "O'Hara <Lab>"
    page.click('[title="QR and link"]')
    page.wait_for_selector('#shareLinkQR svg')
    page.keyboard.press('Escape')
    page.click('[data-tab=logs]')
    page.wait_for_selector('#logContent:text("One")')
    page.fill('#logSearch', 'two')
    assert page.text_content('#logContent') == 'Two'
    page.click('[data-tab=dashboard]')
    before = counts['/api/xray/logs']
    page.wait_for_timeout(3200)
    assert counts['/api/xray/logs'] == before
    page.set_viewport_size({'width': 320, 'height': 720})
    for tab in ['inbounds', 'logs', 'settings', 'isbtv', 'speedtest', 'ssl', 'dashboard']:
        page.click('#menu')
        page.click('[data-tab=' + tab + ']')
        page.wait_for_selector('#tab-' + tab + '.active')
        assert page.evaluate('document.documentElement.scrollWidth <= innerWidth'), tab
    panel.set_setting('panel_domain', 'vpn.example.test')
    panel.set_setting('panel_cert', 'test-cert')
    panel.set_setting('panel_key', 'test-key')
    page.reload()
    page.click('button[aria-label="Quick Create"]')
    assert page.input_value('#qcProfile') == 'throughput'
    assert page.input_value('#qcSNI') == 'vpn.example.test'
    page.select_option('#qcProtocol', 'trojan')
    assert 'resumption' in page.text_content('#qcHint')
    page.select_option('#qcTransport', 'ws')
    assert page.input_value('#qcProfile') == 'standard'
    page.select_option('#qcTransport', 'tcp')
    page.select_option('#qcProfile', 'throughput')
    page.fill('#qcPort', '444')
    with patch.object(panel.ssl, 'SSLContext'):
        page.click('#qcBtn')
        page.wait_for_selector('#resultJson')
    assert page.get_attribute('#resultJson', 'href') == '/api/clients/2/xray.json'
    assert page.input_value('#resultLink').startswith('trojan://')
    assert not errors, errors


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--browser', choices=['chromium', 'webkit', 'firefox'], default='chromium')
    parser.add_argument('--executable', help='Optional path to a local Playwright browser executable')
    args = parser.parse_args()
    with TemporaryDirectory() as tmp, sync_playwright() as pw:
        panel.DB_PATH = str(Path(tmp) / 'panel.db')
        panel.app.config['TESTING'] = True
        panel.init_db()
        browser = getattr(pw, args.browser).launch(executable_path=args.executable)
        try:
            with patch.object(panel, 'apply_xray_config', return_value=(True, 'ok')), \
                    patch.object(panel, 'get_server_ip', return_value='192.0.2.1'):
                check(browser)
            print(args.browser, 'smoke check passed')
        finally:
            browser.close()


if __name__ == '__main__':
    main()
