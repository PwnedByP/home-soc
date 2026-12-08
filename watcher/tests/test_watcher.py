"""Unit tests. Run from watcher/: python -m unittest discover -s tests -t ."""
from __future__ import annotations

import http.client
import json
import os
import tempfile
import threading
import unittest
from datetime import datetime, timezone

from watcher import adguard, nmap, scope
from watcher.core import Config, Watcher
from watcher.schedule import next_run
from watcher.store import Store
from watcher.web import serve


def xml(hosts: dict) -> str:
    """nmap -oX output for {ip: [(port, service)]}."""
    body = []
    for ip, ports in hosts.items():
        port_xml = ''.join(f'<port protocol="tcp" portid="{p}"><state state="open"/><service name="{s}" method="table"/></port>'
                           for p, s in ports)
        body.append(f'<host><status state="up"/><address addr="{ip}" addrtype="ipv4"/><ports>{port_xml}</ports></host>')
    return '<?xml version="1.0"?><nmaprun scanner="nmap">' + ''.join(body) + '</nmaprun>'


class FakeNetwork:
    """Stands in for nmap: answers scans from a dict the test changes between scans."""

    def __init__(self, hosts):
        self.hosts = hosts
        self.commands = []

    def __call__(self, command, timeout=None):
        self.commands.append(command)
        if '-sV' in command:
            host = command[-1]
            wanted = {int(p) for p in command[command.index('-p') + 1].split(',')}
            ports = [(p, s) for p, s in self.hosts.get(host, []) if p in wanted]
            return xml({host: ports}).replace('method="table"/>', 'product="TestServer" version="1.2"/>')
        return xml(self.hosts)


class ScopeTests(unittest.TestCase):
    def test_private_networks_are_accepted_and_merged(self):
        s = scope.parse('192.168.1.0/24, 192.168.1.7, 10.0.0.0/28')
        self.assertEqual(s.targets(), ['10.0.0.0/28', '192.168.1.0/24'])
        self.assertEqual(s.size, 256 + 16)
        self.assertTrue(s.contains('192.168.1.50'))
        self.assertFalse(s.contains('192.168.2.1'))

    def test_public_addresses_are_refused(self):
        for bad in ('8.8.8.8', '1.1.1.0/24', '192.168.0.0/15', '172.32.0.0/16'):
            with self.subTest(bad=bad), self.assertRaisesRegex(scope.ScopeError, 'not a private address'):
                scope.parse(bad)

    def test_other_refusals(self):
        cases = {'127.0.0.1': 'loopback', '169.254.0.0/16': 'link-local', 'fd00::/64': 'IPv6',
                 'banana': 'not a network', '10.0.0.0/8': 'the most is 4096', '100.64.0.0/24': 'CGNAT'}
        for bad, reason in cases.items():
            with self.subTest(bad=bad), self.assertRaisesRegex(scope.ScopeError, reason):
                scope.parse(bad)

    def test_cgnat_only_when_allowed_and_excludes(self):
        s = scope.parse('100.64.0.0/24', exclude='100.64.0.1', allow_cgnat=True)
        self.assertEqual(s.exclude_list(), ['100.64.0.1/32'])
        self.assertFalse(s.contains('100.64.0.1'))
        self.assertTrue(s.contains('100.64.0.2'))

    def test_from_env_never_raises(self):
        self.assertIn('not a private', scope.from_env({'WATCHER_SCOPE': '203.0.113.0/24'}).error)
        empty = scope.from_env({})
        self.assertFalse(empty.configured)
        self.assertEqual(empty.error, '')


class NmapTests(unittest.TestCase):
    def test_command_is_a_connect_scan_with_scope_after_the_separator(self):
        command = nmap.scan_command(['192.168.1.0/24'], ['192.168.1.1/32'], 50)
        self.assertIn('-sT', command)
        self.assertNotIn('-sS', command)
        self.assertEqual(command[command.index('--top-ports') + 1], '50')
        self.assertEqual(command[command.index('--exclude') + 1], '192.168.1.1/32')
        self.assertEqual(command[-2:], ['--', '192.168.1.0/24'])

    def test_parse_keeps_only_open_ports(self):
        text = xml({'10.0.0.2': [(22, 'ssh')]}).replace('</ports>', '<port protocol="tcp" portid="23"><state state="closed"/></port></ports>')
        self.assertEqual(nmap.parse(text), {'10.0.0.2': {(22, 'tcp'): {'service': 'ssh', 'product': '', 'version': ''}}})
        self.assertEqual(nmap.parse(xml({'10.0.0.3': []})), {})
        with self.assertRaises(nmap.NmapError):
            nmap.parse('not xml')


class AdguardTests(unittest.TestCase):
    def test_clients_from_the_last_day_across_pages(self):
        now = datetime(2026, 12, 8, 12, 0, tzinfo=timezone.utc)
        pages = [
            {'data': [{'client': '192.168.1.10', 'time': '2026-12-08T11:00:00.123456789Z', 'client_info': {'name': 'phone'}}]
             + [{'client': '192.168.1.11', 'time': '2026-12-08T10:00:00Z'}] * (adguard.PAGE - 1), 'oldest': '2026-12-08T10:00:00Z'},
            {'data': [{'client': '192.168.1.12', 'time': '2026-12-07T13:00:00+00:00'},
                      {'client': '192.168.1.13', 'time': '2026-12-06T09:00:00Z'}], 'oldest': '2026-12-06T09:00:00Z'},
        ]
        urls = []

        def get(url, auth, timeout):
            urls.append(url)
            return pages[len(urls) - 1]

        clients = adguard.recent_clients('http://adguard:80', 'u:p', now=now, get=get)
        self.assertEqual(clients, {'192.168.1.10': 'phone', '192.168.1.11': '', '192.168.1.12': ''})
        self.assertIn('older_than=2026-12-08T10%3A00%3A00Z', urls[1])

    def test_no_auth_is_an_error(self):
        with self.assertRaises(adguard.AdguardError):
            adguard.recent_clients('http://adguard', '')


class WatcherTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.store = Store(os.path.join(self.dir.name, 'w.db'))
        self.net = FakeNetwork({'192.168.1.1': [(53, 'domain'), (80, 'http')], '192.168.1.20': [(22, 'ssh')]})
        self.dns = {'192.168.1.30': 'tv', '172.18.0.1': ''}
        self.watcher = Watcher(self.store, Config(), scope.parse('192.168.1.0/24'), run=self.net, clients=lambda url, auth: self.dns)

    def tearDown(self):
        self.store.close()
        self.dir.cleanup()

    def test_baseline_is_quiet_then_changes_become_findings(self):
        first = self.watcher.scan('test')
        self.assertEqual((first['status'], first['baseline'], first['new_findings']), ('ok', 1, 0))
        self.assertEqual(first['hosts'], 3)  # two scanned, one from DNS; 172.18.0.1 is outside the scope
        self.assertEqual(self.store.findings(), [])

        self.net.hosts['192.168.1.20'].append((8080, 'http-proxy'))
        self.net.hosts['192.168.1.99'] = [(23, 'telnet')]
        second = self.watcher.scan('test')
        self.assertEqual((second['status'], second['baseline'], second['new_findings']), ('ok', 0, 2))
        findings = {f['kind']: f for f in self.store.findings('open')}
        self.assertEqual(findings['new-device']['ip'], '192.168.1.99')
        self.assertIn('23/tcp telnet (TestServer 1.2)', findings['new-device']['detail'])
        self.assertEqual((findings['new-port']['ip'], findings['new-port']['port']), ('192.168.1.20', 8080))

        third = self.watcher.scan('test')
        self.assertEqual(third['new_findings'], 0)
        self.assertTrue(self.store.acknowledge(findings['new-port']['id'], 'Sam'))
        self.assertFalse(self.store.acknowledge(findings['new-port']['id'], 'Sam'))
        self.assertEqual(len(self.store.findings('open')), 1)

    def test_a_device_heard_only_on_dns_is_a_finding(self):
        self.watcher.scan('test')
        self.dns['192.168.1.31'] = 'laptop'
        self.watcher.scan('test')
        [finding] = self.store.findings('open')
        self.assertEqual(finding['ip'], '192.168.1.31')
        self.assertIn('"laptop"', finding['detail'])

    def test_refused_scope_never_runs_nmap(self):
        watcher = Watcher(self.store, Config(), scope.from_env({'WATCHER_SCOPE': '8.8.8.0/24'}), run=self.net, clients=lambda *a: {})
        self.assertIsNone(watcher.scan('test'))
        self.assertEqual(self.net.commands, [])
        self.assertIsNone(self.store.last_scan())

    def test_nmap_failure_is_recorded_and_no_baseline(self):
        def broken(command, timeout=None):
            raise nmap.NmapError('nmap failed: boom')
        watcher = Watcher(self.store, Config(), scope.parse('192.168.1.0/24'), run=broken, clients=lambda *a: {})
        row = watcher.scan('test')
        self.assertEqual((row['status'], row['note']), ('failed', 'nmap failed: boom'))
        self.assertFalse(self.store.baseline_done())

    def test_dns_failure_still_scans(self):
        def unreachable(url, auth):
            raise adguard.AdguardError("couldn't reach the DNS filter")
        watcher = Watcher(self.store, Config(), scope.parse('192.168.1.0/24'), run=self.net, clients=unreachable)
        row = watcher.scan('test')
        self.assertEqual((row['status'], row['hosts']), ('ok', 2))
        self.assertIn('DNS devices skipped', row['note'])


class ScheduleTests(unittest.TestCase):
    def test_next_run(self):
        self.assertEqual(next_run('03:30', datetime(2026, 12, 8, 2, 0)), datetime(2026, 12, 8, 3, 30))
        self.assertEqual(next_run('03:30', datetime(2026, 12, 8, 3, 30)), datetime(2026, 12, 9, 3, 30))

    def test_config_clamps_and_checks(self):
        config = Config.from_env({'WATCHER_SCAN_AT': '25:00', 'WATCHER_TOP_PORTS': '99999', 'WATCHER_GATE_KEY': ' k '})
        self.assertEqual((config.scan_at, config.top_ports, config.gate_key), ('03:30', 1000, 'k'))


class WebTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.store = Store(os.path.join(self.dir.name, 'w.db'))
        self.net = FakeNetwork({'192.168.1.5': [(22, 'ssh')]})
        self.watcher = Watcher(self.store, Config(gate_key='secret-key'), scope.parse('192.168.1.0/24'), run=self.net, clients=lambda *a: {})
        self.server = self.start(self.watcher)

    def start(self, watcher):
        server = serve(watcher, None, host='127.0.0.1', port=0)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        return server

    def tearDown(self):
        self.store.close()
        self.dir.cleanup()

    def request(self, method, path, headers=None, server=None):
        connection = http.client.HTTPConnection('127.0.0.1', (server or self.server).server_address[1], timeout=5)
        connection.request(method, path, headers=headers or {})
        response = connection.getresponse()
        body = response.read().decode()
        connection.close()
        return response, body

    def gated(self, extra=None):
        return {'x-homesoc-gate-key': 'secret-key', 'x-homesoc-user': 'sam', 'x-homesoc-name': 'Sam%20%3Cb%3E', **(extra or {})}

    def test_health_and_static_are_open_page_is_not(self):
        self.assertEqual(self.request('GET', '/healthz')[0].status, 200)
        self.assertEqual(self.request('GET', '/static/watcher.css')[0].status, 200)
        self.assertEqual(self.request('GET', '/')[0].status, 403)
        self.assertEqual(self.request('GET', '/', {'x-homesoc-gate-key': 'wrong', 'x-homesoc-user': 'sam'})[0].status, 403)

    def test_page_escapes_the_name_and_sets_csp(self):
        response, body = self.request('GET', '/', self.gated())
        self.assertEqual(response.status, 200)
        self.assertIn("default-src 'none'", response.getheader('Content-Security-Policy'))
        self.assertIn('Signed in as Sam &lt;b&gt;', body)
        self.assertIn('Watching <strong>192.168.1.0/24</strong>', body)

    def test_ack_flow_and_cross_site_post_refused(self):
        self.watcher.scan('test')
        self.net.hosts['192.168.1.6'] = [(80, 'http')]
        self.watcher.scan('test')
        [finding] = self.store.findings('open')
        response, _ = self.request('POST', f'/findings/{finding["id"]}/ack', self.gated({'sec-fetch-site': 'cross-site'}))
        self.assertEqual(response.status, 403)
        response, _ = self.request('POST', f'/findings/{finding["id"]}/ack', self.gated({'sec-fetch-site': 'same-origin'}))
        self.assertEqual((response.status, response.getheader('Location')), (303, '/'))
        [acked] = self.store.findings('acknowledged')
        self.assertEqual(acked['acked_by'], 'Sam <b>')

    def test_findings_api_for_the_soc(self):
        self.watcher.scan('test')
        self.net.hosts['192.168.1.6'] = [(80, 'http')]
        self.watcher.scan('test')
        self.assertEqual(self.request('GET', '/api/findings?after=0')[0].status, 403)
        response, body = self.request('GET', '/api/findings?after=0', {'x-homesoc-gate-key': 'secret-key', 'x-homesoc-user': 'soc'})
        self.assertEqual(response.getheader('Content-Type'), 'application/json')
        [row] = json.loads(body)['findings']
        self.assertEqual((row['kind'], row['ip']), ('new-device', '192.168.1.6'))
        _, body = self.request('GET', f'/api/findings?after={row["id"]}', {'x-homesoc-gate-key': 'secret-key', 'x-homesoc-user': 'soc'})
        self.assertEqual(json.loads(body)['findings'], [])

    def test_no_gate_key_configured_refuses_everyone(self):
        open_watcher = Watcher(self.store, Config(gate_key=''), scope.parse('192.168.1.0/24'), run=self.net, clients=lambda *a: {})
        server = self.start(open_watcher)
        response, _ = self.request('GET', '/', {'x-homesoc-gate-key': '', 'x-homesoc-user': 'sam'}, server=server)
        self.assertEqual(response.status, 503)


if __name__ == '__main__':
    unittest.main()
