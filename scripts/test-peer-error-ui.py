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
                                  body=json.dumps(outcome.get('frame', {'error': outcome['message']})) + '\n')
                else:
                    route.fulfill(status=outcome['http'], json=outcome.get('frame', {'error': outcome['message']}))
            else:
                if request.method != 'GET':
                    post_requests.append({'unexpected': True})
                route.fulfill(status=404, json={'error': 'fixture does not implement route'})

        context.route('**/*', respond)
        page = context.new_page()
        page.on('pageerror', lambda _: errors.append(True))
        page.goto(BASE + '/ui')
        page.locator('#statusText').wait_for(state='visible')

        def attempt(mode, english, error=ERROR, status=400, frame=None):
            state.pop('relay', None)
            if mode is not None:
                state['relay'] = mode
            outcome.update(message=error, http=status)
            outcome.pop('frame', None)
            if frame is not None: outcome['frame']=frame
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

        # Distinguish public infrastructure from owner-configured/unknown
        # policy. Never read an address or infer privacy from relay=true.
        def check_relay_notice(relay, policy, english, expected):
            state.update(relay=relay, relay_policy=policy)
            if (page.locator('html').get_attribute('lang') == 'en') != english:
                page.locator('#lang').click()
            page.locator('#peerMenu').click()
            page.locator('#peerContent').wait_for(state='visible')
            notice = page.locator('#peerRelayNotice')
            expect(page.locator('#peerTotals')).to_contain_text('Local limits' if english else '本机限速')
            if expected is None:
                expect(notice).to_be_hidden()
                expect(notice).to_have_text('')
            else:
                expect(notice).to_be_visible()
                expect(notice).to_contain_text(expected)
            page.locator('#peerManager .close').click()

        check_relay_notice(True, 'public', True, 'Public development relays: variable rate limits')
        check_relay_notice(True, 'public', False, '公共开发中继：动态限速')
        check_relay_notice(True, 'custom', True, 'Owner-configured relays')
        check_relay_notice(True, None, True, 'Relay policy unknown')
        check_relay_notice(False, 'public', True, None)
        state.pop('relay_policy', None)

        # The current physical slow-link shape, but a synthetic browser
        # fixture: estimates use verified payload, not reused/sparse bytes.
        state['relay'] = True
        phase = {'observed_elapsed_ms': 300000, 'verified_table_sources': 1,
                 'first_handshake_ms': 800, 'first_verified_table_ms': 2000,
                 'cache_scan_complete_ms': 15000, 'first_peer_payload_ms': 16000,
                 'first_verified_peer_piece_ms': 105000}
        slow = {'model':'synthetic-4b', 'digest':'sha256:'+'a'*64,
                'status':'downloading verified pieces', 'total':2497280256,
                'completed':67108864, 'peer_bytes':12582912, 'origin_bytes':0,
                'reused_bytes':54525952,'speed_bps':46528,'elapsed_ms':270434,
                'peers':1,'retries':0,'phases':phase}
        def check_progress(p, english, active, expected, absent):
            state['active'] = [p] if active else []
            state['last'] = None if active else p
            if (page.locator('html').get_attribute('lang') == 'en') != english:
                page.locator('#lang').click()
            page.locator('#peerMenu').click()
            page.locator('#peerContent').wait_for(state='visible')
            target=page.locator('#peerTransfers')
            expect(target).to_contain_text(p['model'])
            for word in expected: expect(target).to_contain_text(word)
            for word in absent: assert word not in target.text_content(), word
            page.locator('#peerManager .close').click()

        check_progress(slow,True,True,['Estimated remaining at verified average: 15 h',
                       'Estimated time exceeds one hour','Handshake','First verified piece'],[])
        check_progress(slow,False,True,['按已验证平均速度估计剩余 15 小时','预计仍需一小时以上','身份握手','首个已校验分片'],[])
        cache_only={**slow,'completed':54525952,'peer_bytes':0,'peers':0,'speed_bps':0,
                    'phases':{**phase,'first_verified_peer_piece_ms':None}}
        check_progress(cache_only,True,True,['Waiting for a complete verified piece','First unverified payload'],['Estimated remaining','First verified piece'])
        check_progress({**slow,'status':'interrupted'},True,False,['Interrupted'],['Estimated remaining','Estimated time exceeds one hour'])
        check_progress({**slow,'status':'success','completed':slow['total']},True,False,['Last'],['Estimated remaining'])
        check_progress({**slow,'origin_bytes':1},True,True,['synthetic-4b'],['Estimated remaining'])
        check_progress({**slow,'phases':{**phase,'first_peer_payload_ms':400000}},True,True,['Estimated remaining'],['Handshake','First unverified payload'])
        check_progress({**slow,'speed_bps':0},True,True,['First verified piece'],['Estimated remaining'])
        # New receiver observations are unverified diagnostics, never progress.
        raw = {'raw_body_bytes': 2621440, 'last_payload_ms': 299000,
               'active_piece_requests': 1, 'peak_piece_requests': 1,
               'peak_piece_requests_per_source': 1, 'body_deadlines': 1,
               'private_field': 'private-raw-sample'}
        raw_only={**cache_only,'phases':{**cache_only['phases'],'peer_payload_observation':raw}}
        check_progress(raw_only,True,True,
                       ['Raw body reads (not completion): 2.6 MB','Last read before sample: 1 s',
                        'Active requests: 1','Peak per source: 1','Body deadlines: 1'],
                       ['Estimated remaining','First verified piece','private-raw-sample'])
        check_progress(raw_only,False,True,
                       ['应用层原始读取（非完成量）','末次读取距采样 1 秒','当前请求 1','单源峰值 1','分片正文超时 1'],
                       ['按已验证平均速度估计剩余','首个已校验分片','private-raw-sample'])
        no_read={**cache_only,'phases':{**cache_only['phases'],'first_peer_payload_ms':None,
                  'peer_payload_observation':{**raw,'raw_body_bytes':0,'last_payload_ms':None}}}
        check_progress(no_read,True,True,['Raw body reads (not completion): 0 B','No body read observed'],
                       ['Estimated remaining','First unverified payload'])
        check_progress({**slow,'phases':{**phase,'peer_payload_observation':raw}},True,True,
                       ['Estimated remaining at verified average: 15 h'],['Raw body reads'])
        check_progress({**raw_only,'phases':{**raw_only['phases'],
                       'peer_payload_observation':{**raw,'last_payload_ms':400000}}},True,True,
                       ['Waiting for a complete verified piece'],['Raw body reads'])
        check_progress({**raw_only,'phases':{**raw_only['phases'],
                       'peer_payload_observation':{**raw,'peak_piece_requests_per_source':2}}},True,True,
                       ['Waiting for a complete verified piece'],['Raw body reads'])
        check_progress({**raw_only,'phases':{**raw_only['phases'],
                       'peer_payload_observation':{**raw,'raw_body_bytes':'2621440'}}},True,True,
                       ['Waiting for a complete verified piece'],['Raw body reads'])
        check_progress({**raw_only,'status':'interrupted'},True,False,
                       ['Interrupted','Raw body reads (not completion): 2.6 MB','Last read before sample: 1 s'],
                       ['Estimated remaining','First verified piece'])
        # Recent verified goodput is not the lifetime transfer average or raw
        # network traffic. Historical long gaps do not imply current stall.
        def health(p, elapsed, recent, first, last, max_gap):
            total=p['peer_bytes']; window=min(elapsed,120000)
            return {'observed_elapsed_ms':elapsed,'recent_window_ms':window,
                    'peer_bytes':total,'recent_peer_bytes':recent,
                    'overall_bps':total*1000//elapsed if elapsed else 0,
                    'recent_bps':recent*1000//window if window else 0,
                    'first_verified_ms':first,'last_verified_ms':last,
                    'current_gap_ms':elapsed-(last if last is not None else 0),'max_gap_ms':max_gap,
                    'recent_sampled_route_bytes':{'direct':0,'relay':recent,'unknown':0},
                    'private_unrecognized_field':'not-for-display'}
        slow_now={**slow,'verified_route_health':health(slow,300000,4194304,105000,250000,105000)}
        check_progress(slow_now,True,True,
                       ['Recent verified P2P (120 s): 35 KB/s','At sample, since last verified piece (or start): 50 s',
                        'Max observed gap: 105 s','Recent verified P2P rate is below 512 KiB/s',
                        'Estimated remaining at recent verified P2P rate: 20 h'],
                       ['Estimated remaining at verified average','No new verified P2P piece for at least 55 s','not-for-display'])
        check_progress(slow_now,False,True,['近期已校验 P2P（120 秒）：35 KB/s','历史最长间隔 105 秒',
                       '近期已校验 P2P 速度低于 512 KiB/s','按近期已校验 P2P 速度估计剩余 20 小时'],[])
        before_warning={**slow,'verified_route_health':health(slow,300000,4194304,105000,245001,105000)}
        check_progress(before_warning,True,True,['Estimated remaining at recent verified P2P rate'],
                       ['No new verified P2P piece for at least 55 s'])
        at_warning={**slow,'verified_route_health':health(slow,300000,4194304,105000,245000,105000)}
        check_progress(at_warning,True,True,['No new verified P2P piece for at least 55 s'],
                       ['Estimated remaining'])
        stalled={**slow,'verified_route_health':health(slow,300000,0,105000,170000,130000)}
        check_progress(stalled,True,True,['Recent verified P2P (120 s): 0 B/s','No new verified P2P piece for at least 55 s'],
                       ['Estimated remaining','Estimated time exceeds one hour'])
        recovered={**slow,'peer_bytes':125829120,'completed':125829120+slow['reused_bytes']}
        recovered['verified_route_health']=health(recovered,300000,100663296,105000,290000,105000)
        check_progress(recovered,True,True,['Recent verified P2P (120 s): 838.9 KB/s','Max observed gap: 105 s',
                       'At sample, since last verified piece (or start): 10 s','Estimated remaining at recent verified P2P rate'],
                       ['No new verified P2P piece for at least 55 s','Recent verified P2P rate is below 512 KiB/s'])
        early={**slow,'elapsed_ms':80000,'verified_route_health':health(slow,80000,slow['peer_bytes'],20000,75000,20000)}
        check_progress(early,True,True,['Recent verified P2P (80 s)','Estimated remaining at verified average'],
                       ['Estimated remaining at recent verified P2P rate','Recent verified P2P rate is below 512 KiB/s'])
        mixed={**slow_now,'origin_bytes':100,'completed':slow_now['completed']+100}
        check_progress(mixed,True,True,['Recent verified P2P (120 s)','Estimated remaining at verified average'],
                       ['Estimated remaining at recent verified P2P rate','Recent verified P2P rate is below 512 KiB/s'])
        for bad in ({'recent_bps':1234},{'current_gap_ms':999999},
                    {'recent_sampled_route_bytes':{'direct':0,'relay':1,'unknown':0}},
                    {'peer_bytes':slow['peer_bytes']-1}):
            check_progress({**slow_now,'verified_route_health':{**slow_now['verified_route_health'],**bad}},True,True,
                           ['Estimated remaining at verified average'],['Recent verified P2P','Max observed gap'])
        finished={**stalled,'status':'success','total':stalled['completed']}
        check_progress(finished,True,False,['Last','Max observed gap: 130 s'],
                       ['No new verified P2P piece for at least 55 s','Estimated remaining'])
        state['active']=[]; state.pop('last',None)

        # Reuse the same conservative verified-byte window on the official
        # engine installation panel. Inject only a synthetic status frame,
        # not an installation request or real archive transfer.
        engine_status={'phase':'acquiring','stage':'acquisition','backend':'cuda13','job_id':9,
                       'owner_intent_guard':{'schema':1,'instance_id':'a'*32,'previous_job_id':9},
                       'transfer':{**stalled,'serial_source_handoffs':1}}
        def engine_progress(status, english, expected, absent):
            if (page.locator('html').get_attribute('lang') == 'en') != english:
                page.locator('#lang').click()
            result=page.evaluate('s=>{renderEngineInstall(s);return document.getElementById("engineInstallState").textContent}',status)
            for word in expected: assert word in result,word
            for word in absent: assert word not in result,word
        engine_progress(engine_status,True,['Recent verified P2P (120 s): 0 B/s',
            'No new verified P2P piece for at least 55 s','Verified alternate source switches: 1'],
            ['not-for-display','synthetic-4b'])
        engine_progress(engine_status,False,['近期已校验 P2P（120 秒）：0 B/s','至少 55 秒没有新的已校验 P2P 分片',
            '已验证备用来源切换次数：1'],['not-for-display'])
        broken={**engine_status,'transfer':{**engine_status['transfer'],
            'verified_route_health':{**stalled['verified_route_health'],'recent_bps':999}}}
        engine_progress(broken,True,['Current archive'],['Recent verified P2P','Verified alternate source switches','No new verified P2P piece'])
        engine_progress({'phase':'idle','owner_intent_guard':{'schema':1,'instance_id':'a'*32,'previous_job_id':0}},True,[],[])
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
        private = 'synthetic-private-path-and-address'
        for code, english_text, chinese_text in [
            ('source-refused','A source refused this request','来源已拒绝当前取件'),
            ('source-unreachable','No authorized source was reachable','未找到可访问的已授权来源'),
            ('source-exhausted','All available source recovery attempts are exhausted','所有可用来源的恢复尝试已耗尽'),
            ('integrity-rejected','Integrity verification failed','数据完整性校验失败'),
            ('cache-entry-refused','Unsafe local cache entry','本机缓存路径不安全'),
            ('insufficient-storage','Insufficient model cache storage','模型缓存磁盘空间不足'),
            ('unknown-code','Download not confirmed','下载未确认完成'),
        ]:
            for english, expected in [(True,english_text),(False,chinese_text)]:
                for status in [400,200]:
                    message=attempt(False,english,status=status,frame={'error':private,'code':code})
                    assert expected in message and private not in message, (code,english,status,message)
                    if code=='source-refused':
                        assert 'expired' not in message and '过期' not in message
        assert len(post_requests)==33 and not errors and not external
        # Return to English for independent completion checks.
        if page.locator('html').get_attribute('lang') != 'en':
            page.locator('#lang').click()

        # A success-looking NDJSON frame with missing or mismatched proof must
        # never be labeled as independently verified by the browser.
        pin = 'a' * 64
        expected = {'model': 'synthetic-model', 'tickets': [TICKET], 'replace': False, 'stream': True,
                    'expected_digest': 'sha256:' + pin, 'expected_bytes': 123456}
        frames = [
            {'status':'success'},
            {'status':'success', 'independent_pin_verified':True, 'digest':'sha256:'+'b'*64, 'bytes':123456},
            {'status':'success', 'independent_pin_verified':True, 'digest':'sha256:'+pin, 'bytes':123457},
            {'status':'success', 'independent_pin_verified':True, 'digest':'sha256:'+pin, 'bytes':123456},
        ]
        for i, frame in enumerate(frames):
            outcome.update(http=200, frame=frame)
            page.locator('#peerMenu').click()
            page.locator('#peerContent').wait_for(state='visible')
            page.locator('#privateIn').fill(TICKET)
            page.locator('#fetchName').fill('synthetic-model')
            page.locator('#peerPin summary').click()
            page.locator('#peerExpectedSha').fill(pin)
            page.locator('#peerExpectedBytes').fill('123456')
            before=len(post_requests)
            page.locator('#peerFetch').click()
            if i < 3:
                expect(page.locator('#peerError')).to_contain_text('Completion proof did not match')
                expect(page.locator('#peerMessage')).to_have_text('')
                expect(page.locator('#peerExpectedSha')).to_have_value(pin)
            else:
                expect(page.locator('#peerMessage')).to_have_text('synthetic-model · Download complete · Independent identity verified')
                expect(page.locator('#peerExpectedSha')).to_have_value('')
                expect(page.locator('#peerExpectedBytes')).to_have_value('')
            page.locator('#peerActivity').wait_for(state='hidden')
            assert post_requests[before:] == [expected]
            page.locator('#peerManager .close').click()
            expect(page.locator('#peerExpectedSha')).to_have_value('')
            expect(page.locator('#peerExpectedBytes')).to_have_value('')
        assert len(post_requests) == 37 and not errors and not external
        storage=page.evaluate('JSON.stringify(localStorage)')
        assert TICKET not in storage and pin not in storage
        context.close()
        browser.close()
    print('PASS 69 controlled browser UI cases; relay policy, recent verified health, estimates, phases, raw observations, errors and independent proof, no real network or transfer')


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--browser', required=True)
    run(parser.parse_args().browser)
