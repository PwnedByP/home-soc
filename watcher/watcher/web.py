"""The watcher's page, reached only through the front door's gate on port 8082."""
from __future__ import annotations

import hmac
import html
import json
import logging
import re
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib import resources

log = logging.getLogger('watcher')

CSP = "default-src 'none'; style-src 'self'; img-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
STATIC = {'/static/watcher.css': 'text/css; charset=utf-8'}


def esc(value) -> str:
    return html.escape('' if value is None else str(value), quote=True)


def when(stamp) -> str:
    if not stamp:
        return '—'
    return time.strftime('%d %b %H:%M', time.localtime(stamp)).lstrip('0')


def ago(stamp, now) -> str:
    if not stamp:
        return 'never'
    seconds = max(0, int(now - stamp))
    for size, unit in ((86400, 'day'), (3600, 'hour'), (60, 'minute')):
        if seconds >= size:
            count = seconds // size
            return f'{count} {unit}{"" if count == 1 else "s"} ago'
    return 'just now'


KIND = {'new-device': 'New device', 'new-port': 'New open port'}


def render(watcher, scheduler, viewer: str, now: float) -> str:
    store, scope = watcher.store, watcher.scope
    last = store.last_scan()
    open_findings = store.findings('open')
    acknowledged = store.findings('acknowledged', limit=30)
    devices = store.devices()
    ports = {}
    for row in store.all_ports():
        ports.setdefault(row['ip'], []).append(row)
    scans = store.recent_scans(10)
    running = watcher.scanning

    parts = ['<!doctype html><html lang="en"><head><meta charset="utf-8">',
             '<meta name="viewport" content="width=device-width, initial-scale=1">',
             '<meta name="referrer" content="no-referrer">']
    if running:
        parts.append('<meta http-equiv="refresh" content="10">')
    parts.append('<title>Network watcher · Home SOC</title><link rel="stylesheet" href="/static/watcher.css"></head><body>')
    parts.append(f'<header><h1>Network watcher</h1><p class="who">Signed in as {esc(viewer)}</p></header><main>')

    # Where things stand.
    parts.append('<section class="status" aria-labelledby="status-h"><h2 id="status-h">Status</h2>')
    if scope.error:
        parts.append(f'<p class="bad"><strong>Not scanning: the scope was refused.</strong> {esc(scope.error)}</p>'
                     '<p>Fix <code>WATCHER_SCOPE</code> in <code>.env</code>, then restart the watcher: '
                     '<code>docker compose up -d watcher</code>.</p>')
    elif not scope.configured:
        parts.append('<p class="warn"><strong>Not scanning yet: no scope is set.</strong> Tell the watcher which network is yours by '
                     'setting <code>WATCHER_SCOPE</code> in <code>.env</code> (for example <code>192.168.1.0/24</code>), '
                     'or run <code>./setup.sh</code> again. Then: <code>docker compose up -d watcher</code>.</p>')
    else:
        excluded = f' (skipping {esc(", ".join(scope.exclude_list()))})' if scope.excludes else ''
        parts.append(f'<p>Watching <strong>{esc(", ".join(scope.targets()))}</strong>{excluded}, {scope.size} addresses.</p>')
    if running:
        parts.append('<p class="running" role="status">A scan is running. This page refreshes until it finishes.</p>')
    if last:
        parts.append(f'<p>Last scan: {esc(ago(last["finished_at"] or last["started_at"], now))}, {esc(last["status"])}'
                     f'{" — " + esc(last["note"]) if last["note"] else ""}.</p>')
    if scheduler is not None and scheduler.next_at is not None and scope.configured:
        parts.append(f'<p>Next scan: {esc(scheduler.next_at.strftime("%d %b %H:%M").lstrip("0"))}.</p>')
    disabled = '' if scope.configured and not running else ' disabled'
    parts.append(f'<form method="post" action="/scan"><button type="submit"{disabled}>Scan now</button></form></section>')

    # What changed.
    parts.append(f'<section aria-labelledby="findings-h"><h2 id="findings-h">Findings to look at <span class="count">{len(open_findings)}</span></h2>')
    if not open_findings:
        baseline = store.baseline_done()
        parts.append('<p class="quiet">Nothing new. ' + ('New devices and newly opened ports will show up here.' if baseline
                     else 'The first scan learns your network; changes after it show up here.') + '</p>')
    else:
        parts.append('<ul class="findings">')
        for f in open_findings:
            parts.append(f'<li><div><span class="kind">{esc(KIND.get(f["kind"], f["kind"]))}</span> '
                         f'<strong class="ip">{esc(f["ip"])}</strong> <span class="when">{esc(when(f["created_at"]))}</span>'
                         f'<p>{esc(f["detail"])}</p></div>'
                         f'<form method="post" action="/findings/{int(f["id"])}/ack"><button type="submit">Acknowledge</button></form></li>')
        parts.append('</ul>')
    if acknowledged:
        parts.append(f'<details><summary>Acknowledged ({len(acknowledged)})</summary><ul class="findings done">')
        for f in acknowledged:
            parts.append(f'<li><div><span class="kind">{esc(KIND.get(f["kind"], f["kind"]))}</span> <strong class="ip">{esc(f["ip"])}</strong>'
                         f'<p>{esc(f["detail"])}</p><p class="when">Acknowledged by {esc(f["acked_by"])}, {esc(when(f["acked_at"]))}</p></div></li>')
        parts.append('</ul></details>')
    parts.append('</section>')

    # What's there.
    parts.append(f'<section aria-labelledby="devices-h"><h2 id="devices-h">Devices <span class="count">{len(devices)}</span></h2>')
    if devices:
        parts.append('<div class="scroll"><table><thead><tr><th scope="col">Address</th><th scope="col">Name</th><th scope="col">Open ports</th>'
                     '<th scope="col">Seen by</th><th scope="col">First seen</th><th scope="col">Last seen</th></tr></thead><tbody>')
        for d in devices:
            port_text = ', '.join(f'{p["port"]}/{p["proto"]}' + (f' {p["service"]}' if p['service'] else '') for p in ports.get(d['ip'], [])) or '—'
            seen_by = {'scan': 'scan', 'dns': 'DNS', 'dns+scan': 'scan, DNS'}.get(d['seen_by'], d['seen_by'])
            parts.append(f'<tr><td class="ip">{esc(d["ip"])}</td><td>{esc(d["name"] or "—")}</td><td>{esc(port_text)}</td>'
                         f'<td>{esc(seen_by)}</td><td>{esc(when(d["first_seen"]))}</td><td>{esc(ago(d["last_seen"], now))}</td></tr>')
        parts.append('</tbody></table></div>')
    else:
        parts.append('<p class="quiet">No devices yet.</p>')
    parts.append('</section>')

    parts.append('<section aria-labelledby="scans-h"><h2 id="scans-h">Recent scans</h2>')
    if scans:
        parts.append('<div class="scroll"><table><thead><tr><th scope="col">Started</th><th scope="col">Why</th><th scope="col">Result</th>'
                     '<th scope="col">Devices</th><th scope="col">Open ports</th><th scope="col">New findings</th></tr></thead><tbody>')
        for s in scans:
            result = 'baseline' if s['baseline'] and s['status'] == 'ok' else s['status']
            parts.append(f'<tr><td>{esc(when(s["started_at"]))}</td><td>{esc(s["trigger"])}</td><td title="{esc(s["note"])}">{esc(result)}</td>'
                         f'<td>{s["hosts"]}</td><td>{s["open_ports"]}</td><td>{s["new_findings"]}</td></tr>')
        parts.append('</tbody></table></div>')
    else:
        parts.append('<p class="quiet">No scans yet.</p>')
    parts.append('</section></main></body></html>')
    return ''.join(parts)


def make_handler(watcher, scheduler, clock=time.time):
    gate_key = watcher.config.gate_key

    class Handler(BaseHTTPRequestHandler):
        server_version = 'home-soc-watcher'
        sys_version = ''

        def log_message(self, fmt, *args):
            log.debug('%s %s', self.address_string(), fmt % args)

        def _send(self, status: int, body: str = '', content_type='text/html; charset=utf-8', extra=None):
            data = body.encode('utf-8')
            self.send_response(status)
            self.send_header('Content-Type', content_type)
            self.send_header('Content-Length', str(len(data)))
            self.send_header('Content-Security-Policy', CSP)
            self.send_header('X-Content-Type-Options', 'nosniff')
            self.send_header('Referrer-Policy', 'no-referrer')
            self.send_header('Cache-Control', 'no-store')
            for name, value in (extra or {}).items():
                self.send_header(name, value)
            self.end_headers()
            if self.command != 'HEAD':
                self.wfile.write(data)

        def _message(self, status: int, title: str, text: str):
            self._send(status, f'<!doctype html><html lang="en"><head><meta charset="utf-8"><title>{esc(title)}</title>'
                               f'<link rel="stylesheet" href="/static/watcher.css"></head><body><main><h1>{esc(title)}</h1>'
                               f'<p>{esc(text)}</p></main></body></html>')

        def _viewer(self):
            """Who the gate says this is, or None when the request didn't come through the gate."""
            if not gate_key:
                return None
            if not hmac.compare_digest(self.headers.get('x-homesoc-gate-key', '').encode(), gate_key.encode()):
                return None
            user = self.headers.get('x-homesoc-user', '')
            name = urllib.parse.unquote(self.headers.get('x-homesoc-name', '')) or user
            return name or None

        def _gate(self):
            viewer = self._viewer()
            if viewer is None:
                if not gate_key:
                    self._message(503, 'Not set up', 'WATCHER_GATE_KEY is not set. Run ./setup.sh again, then docker compose up -d.')
                else:
                    self._message(403, 'Open this through Home SOC', 'Sign in at the front door and open the Network watcher from there.')
            return viewer

        def do_HEAD(self):
            self.do_GET()

        def do_GET(self):
            path = urllib.parse.urlsplit(self.path).path
            if path == '/healthz':
                return self._send(200, 'ok\n', 'text/plain; charset=utf-8')
            if path in STATIC:
                body = resources.files('watcher').joinpath('static', path.rsplit('/', 1)[1]).read_text('utf-8')
                return self._send(200, body, STATIC[path], {'Cache-Control': 'max-age=3600'})
            viewer = self._gate()
            if viewer is None:
                return None
            if path == '/api/findings':
                # For the SOC assistant, which sends the same key as the gate.
                query = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
                try:
                    after = max(0, int(query.get('after', ['0'])[0]))
                except ValueError:
                    after = 0
                rows = watcher.store.findings_after(after)
                return self._send(200, json.dumps({'findings': rows}), 'application/json')
            if path != '/':
                return self._message(404, 'Not found', 'There is nothing at this address.')
            return self._send(200, render(watcher, scheduler, viewer, clock()))

        def do_POST(self):
            path = urllib.parse.urlsplit(self.path).path
            viewer = self._gate()
            if viewer is None:
                return None
            # A form on this page, not one on some other site the person happens to have open.
            if self.headers.get('sec-fetch-site', 'same-origin') not in ('same-origin', 'none'):
                return self._message(403, 'Refused', 'That request came from another site.')
            length = int(self.headers.get('content-length') or 0)
            if length > 4096:
                return self._message(413, 'Too large', 'That request is too large.')
            self.rfile.read(length)
            if path == '/scan':
                if watcher.scan_in_background('manual'):
                    log.info('%s started a scan', viewer)
                return self._send(303, '', extra={'Location': '/'})
            match = re.fullmatch(r'/findings/(\d{1,12})/ack', path)
            if match:
                if watcher.store.acknowledge(int(match.group(1)), viewer):
                    log.info('%s acknowledged finding %s', viewer, match.group(1))
                return self._send(303, '', extra={'Location': '/'})
            return self._message(404, 'Not found', 'There is nothing at this address.')

    return Handler


def serve(watcher, scheduler, host='0.0.0.0', port=8000):
    server = ThreadingHTTPServer((host, port), make_handler(watcher, scheduler))
    server.daemon_threads = True
    log.info('Watcher page on :%d', port)
    return server
