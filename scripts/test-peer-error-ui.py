#!/usr/bin/env python3
"""Browser UI contract for a known unreachable-source response (no real network)."""
import argparse
import json
import re
from pathlib import Path

from playwright.sync_api import expect, sync_playwright

ERROR = 'no reachable peer provided the pinned piece table'
TICKET = 'synthetic-private-ticket-not-a-valid-capability'
BASE = 'http://127.0.0.1:8734'


def run(browser_path):
    html = (Path(__file__).resolve().parents[1] / 'src/index.html').read_text()
    with sync_playwright() as pw:
        browser = pw.chromium.launch(executable_path=browser_path, headless=True,
                                     args=['--no-sandbox', '--disable-dev-shm-usage'])
        context = browser.new_context(viewport={'width': 1280, 'height': 800})
        state = {'enabled': True, 'receive_only': True, 'relay': False,
                 'parallelism': 2, 'shares': [], 'peers': [], 'active': []}
        outcome = {'message': ERROR, 'http': 400}
        post_requests, external, errors = [], [], []

        def respond(route):
            request = route.request
            if not request.url.startswith(BASE + '/'):
                external.append(True)
                route.abort()
                return
            path = request.url[len(BASE):]
            if path == '/ui':
                route.fulfill(content_type='text/html', body=html)
            elif path in ('/api/tags', '/api/ps'):
                route.fulfill(json={'models': []})
            elif path == '/api/p2p' and request.method == 'GET':
                route.fulfill(json=state)
            elif path == '/api/p2p/fetch' and request.method == 'POST':
                post_requests.append(request.post_data_json)
                if outcome['http'] == 200:
                    route.fulfill(content_type='application/x-ndjson',
                                  body=json.dumps({'error': outcome['message']}) + '\n')
                else:
                    route.fulfill(status=outcome['http'], json={'error': outcome['message']})
            else:
                if request.method != 'GET':
                    post_requests.append({'unexpected': True})
                route.fulfill(status=404, json={'error': 'fixture does not implement route'})

        context.route('**/*', respond)
        page = context.new_page()
        page.on('pageerror', lambda _: errors.append(True))
        page.goto(BASE + '/ui')
        page.locator('#statusText').wait_for(state='visible')

        def attempt(mode, english, error=ERROR, status=400):
            state.pop('relay', None)
            if mode is not None:
                state['relay'] = mode
            outcome.update(message=error, http=status)
            if (page.locator('html').get_attribute('lang') == 'en') != english:
                page.locator('#lang').click()
            page.locator('#peerMenu').click()
            page.locator('#peerContent').wait_for(state='visible')
            page.locator('#privateIn').fill(TICKET)
            page.locator('#fetchName').fill('synthetic-model')
            before = len(post_requests)
            page.locator('#peerFetch').click()
            expect(page.locator('#peerError')).to_have_text(re.compile(r'.+'))
            message = page.locator('#peerError').text_content()
            page.locator('#peerActivity').wait_for(state='hidden')
            assert post_requests[before:] == [{'model': 'synthetic-model', 'tickets': [TICKET], 'replace': False, 'stream': True}]
            assert page.locator('#privateIn').input_value() == TICKET  # retry is not automatic
            assert TICKET not in message
            page.locator('#peerManager .close').click()
            expect(page.locator('#privateIn')).to_have_value('')  # no ticket retained across reopen
            return message

        en = attempt(False, True)
        assert 'No authorized source was reachable.' in en and 'direct connections only' in en
        assert 'If all device owners and network policies permit it' in en and 'No automatic switch.' in en
        zh = attempt(False, False, status=200)
        assert '未找到可访问的已授权来源' in zh and '仅允许直连' in zh
        assert '网络策略允许' in zh and '不会自动切换' in zh
        already_relay = attempt(True, True)
        assert 'No authorized source was reachable.' in already_relay and 'direct connections only' not in already_relay
        unknown = attempt(None, True)
        assert 'No authorized source was reachable.' in unknown and 'direct connections only' not in unknown
        unrelated = attempt(False, True, error='model digest mismatch')
        assert unrelated == 'model digest mismatch'
        assert len(post_requests) == 5 and not errors and not external
        assert TICKET not in page.evaluate('JSON.stringify(localStorage)')
        context.close()
        browser.close()
    print('PASS 5 controlled browser UI cases; error guidance only, no real network or transfer')


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--browser', required=True)
    run(parser.parse_args().browser)
