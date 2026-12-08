"""The SOC assistant's pages, reached only through the front door's gate on port 8083."""
from __future__ import annotations

import email.parser
import email.policy
import hmac
import html
import logging
import os
import re
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib import resources

from . import attack

log = logging.getLogger('soc')

CSP = "default-src 'none'; style-src 'self'; img-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
STATIC = {'/static/soc.css': 'text/css; charset=utf-8'}
STATUS_TABS = (('open', 'Open'), ('acknowledged', 'Acknowledged'), ('false-positive', 'False positives'), ('all', 'All'))
STATUS_WORDS = {'open': 'Open', 'acknowledged': 'Acknowledged', 'false-positive': 'False positive'}
SOURCE_LABELS = {'dns': 'DNS filter', 'watcher': 'Network watcher', 'frontdoor': 'Front door sign-ins', 'files': 'Log files',
                 'notify-ntfy': 'Notifications (ntfy)', 'notify-webhook': 'Notifications (webhook)'}
UPLOAD_MAX = 20 * 1024 * 1024


def esc(value) -> str:
    return html.escape('' if value is None else str(value), quote=True)


def when(stamp) -> str:
    return time.strftime('%d %b %H:%M', time.localtime(stamp)).lstrip('0') if stamp else '—'


def ago(stamp, now) -> str:
    if not stamp:
        return 'never'
    seconds = max(0, int(now - stamp))
    for size, unit in ((86400, 'day'), (3600, 'hour'), (60, 'minute')):
        if seconds >= size:
            count = seconds // size
            return f'{count} {unit}{"" if count == 1 else "s"} ago'
    return 'just now'


def page(title: str, viewer: str, body: str, refresh: bool = False) -> str:
    return ('<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">'
            '<meta name="referrer" content="no-referrer">' + ('<meta http-equiv="refresh" content="15">' if refresh else '') +
            f'<title>{esc(title)} · Home SOC</title><link rel="stylesheet" href="/static/soc.css"></head><body>'
            f'<header><h1><a href="/">SOC assistant</a></h1><p class="who">Signed in as {esc(viewer)}</p></header><main>{body}</main></body></html>')


def badge(severity: str) -> str:
    return f'<span class="sev sev-{esc(severity)}">{esc(severity)}</span>'


def technique_list(ids) -> str:
    if not ids:
        return '<p class="quiet">No ATT&amp;CK technique fits this one.</p>'
    items = []
    for t in attack.describe(ids):
        label = f'{t["name"]}' if t['name'] else 'not in the bundled list'
        tactics = f' <span class="quiet">({esc(", ".join(t["tactics"]))})</span>' if t['tactics'] else ''
        items.append(f'<li><a href="{esc(t["url"])}" rel="noopener noreferrer"><code>{esc(t["id"])}</code> {esc(label)}</a>{tactics}</li>')
    return '<ul class="techniques">' + ''.join(items) + '</ul>'


def render_home(engine, viewer: str, now: float, status: str, notice: str = '') -> str:
    store, config = engine.store, engine.config
    counts = store.counts_by_status()
    parts = []
    if notice:
        parts.append(f'<p class="notice" role="status">{esc(notice)}</p>')

    parts.append('<section aria-labelledby="status-h"><h2 id="status-h">Status</h2>')
    model = config.model
    if not model.configured:
        parts.append('<p>No model is set, so incidents come from the rules alone, with their ATT&amp;CK techniques but no write-up. '
                     'To add one, set <code>SOC_LLM_URL</code> and <code>SOC_LLM_MODEL</code> in <code>.env</code> (see the README).</p>')
    else:
        parts.append(f'<p>Model: <strong>{esc(model.model)}</strong> at <code>{esc(model.url)}</code>.</p>')
        if not model.local:
            parts.append('<p class="warn"><strong>This model is not on your network.</strong> Each incident\'s evidence (log lines, '
                         'addresses, usernames) is sent to it. Use a local model if that is not what you want.</p>')
    rows = [s for s in store.sources() if not s['name'].startswith('file:')]
    if rows:
        parts.append('<div class="scroll"><table><thead><tr><th scope="col">Source</th><th scope="col">Last read</th>'
                     '<th scope="col">Events</th><th scope="col">Problem</th></tr></thead><tbody>')
        for s in rows:
            problem = s['error'] if s['error'] and (s['error_at'] or 0) >= (s['ok_at'] or 0) else ''
            parts.append(f'<tr><td>{esc(SOURCE_LABELS.get(s["name"], s["name"]))}</td><td>{esc(ago(s["ok_at"], now))}</td>'
                         f'<td>{s["events"]}</td><td class="{"bad" if problem else "quiet"}">{esc(problem or "—")}</td></tr>')
        parts.append('</tbody></table></div>')
    files = [s for s in store.sources() if s['name'].startswith('file:')]
    if files:
        parts.append('<details><summary>Log files read (' + str(len(files)) + ')</summary><ul class="files">')
        for s in files:
            problem = f' — <span class="bad">{esc(s["error"])}</span>' if s['error'] else ''
            parts.append(f'<li><code>{esc(os.path.basename(s["name"][5:]))}</code>: {s["events"]} events, {esc(ago(s["ok_at"], now))}{problem}</li>')
        parts.append('</ul></details>')
    parts.append('</section>')

    parts.append('<section aria-labelledby="upload-h"><h2 id="upload-h">Add a log file</h2>'
                 '<p>A Linux <code>auth.log</code>, a Windows Security log exported as JSON, or alerts from another tool as JSON '
                 '(see the README for how). Or drop files in the <code>soc-inbox</code> folder next to <code>compose.yaml</code>.</p>'
                 '<form method="post" action="/upload" enctype="multipart/form-data" class="upload">'
                 '<label for="file">Log file</label><input id="file" name="file" type="file" required>'
                 '<button type="submit">Add it</button></form></section>')

    tabs = []
    for key, label in STATUS_TABS:
        n = sum(counts.values()) if key == 'all' else counts.get(key, 0)
        current = ' aria-current="page"' if key == status else ''
        tabs.append(f'<a href="/?status={key}"{current}>{esc(label)} <span class="count">{n}</span></a>')
    incidents = store.incidents(None if status == 'all' else status)
    parts.append(f'<section aria-labelledby="inc-h"><h2 id="inc-h">Incidents</h2><nav class="tabs" aria-label="Filter incidents">{"".join(tabs)}</nav>')
    if not incidents:
        parts.append('<p class="quiet">' + ('Nothing open. New incidents show up here, worst first.' if status == 'open' else 'None.') + '</p>')
    else:
        parts.append('<ul class="incidents">')
        for i in sorted(incidents, key=lambda r: (-{'high': 3, 'medium': 2, 'low': 1}[r['severity']], -r['last_seen'])):
            ids = ' '.join(f'<code>{esc(t)}</code>' for t in i['techniques'])
            pending = ' <span class="quiet">· the model is looking at it</span>' if i['analysis_status'] in ('pending', 'running') else ''
            parts.append(f'<li>{badge(i["severity"])} <a href="/incidents/{int(i["id"])}">{esc(i["title"])}</a>'
                         f'<p class="meta">{ids} <span class="quiet">{i["event_count"]} event{"s" if i["event_count"] != 1 else ""}, '
                         f'last {esc(ago(i["last_seen"], now))}{"" if status != "all" else " · " + esc(STATUS_WORDS[i["status"]])}</span>{pending}</p></li>')
        parts.append('</ul>')
    parts.append('</section>')
    return page('Incidents', viewer, ''.join(parts))


def render_incident(engine, viewer: str, incident: dict, now: float) -> str:
    store = engine.store
    evidence = store.evidence(incident['id'], 200)
    i = incident
    parts = [f'<p><a href="/">← All incidents</a></p><section><h2>{badge(i["severity"])} {esc(i["title"])}</h2>',
             f'<p class="meta">{esc(STATUS_WORDS[i["status"]])}' + (f' by {esc(i["closed_by"])}, {esc(when(i["closed_at"]))}' if i['closed_by'] else '') +
             f' · {i["event_count"]} event{"s" if i["event_count"] != 1 else ""} · first {esc(when(i["first_seen"]))}, last {esc(when(i["last_seen"]))}</p>',
             f'<h3>What the rules found</h3><p>{esc(i["summary"])}</p>']

    parts.append('<h3>The model\'s view</h3>')
    analysis = i['analysis']
    if i['analysis_status'] in ('pending', 'running'):
        parts.append('<p class="running" role="status">The model is looking at it. This page refreshes until it is done.</p>')
    elif i['analysis_status'] == 'error':
        parts.append(f'<p class="bad">The model couldn\'t answer: {esc(i["analysis_error"])}</p>')
    elif analysis:
        parts.append(f'<p>{esc(analysis["summary"])}</p><p class="meta">Confidence: {esc(analysis["confidence"])} · {esc(analysis.get("model", ""))}</p>')
        if analysis.get('next_steps'):
            parts.append('<ol class="steps">' + ''.join(f'<li>{esc(s)}</li>' for s in analysis['next_steps']) + '</ol>')
    elif not engine.config.model.configured:
        parts.append('<p class="quiet">No model is set: the rules\' findings and techniques above are the whole story.</p>')
    else:
        parts.append('<p class="quiet">Not asked yet.</p>')

    parts.append('<h3>ATT&amp;CK techniques</h3>' + technique_list(i['techniques']))
    others = [t for t in i['candidates'] if t not in i['techniques']]
    if others:
        parts.append('<p class="quiet">Also possible: ' + ', '.join(f'<code>{esc(t)}</code> {esc(attack.name(t))}' for t in others) + '</p>')

    actions = []
    for target, label in (('acknowledged', 'Acknowledge'), ('false-positive', 'False positive'), ('open', 'Reopen')):
        if target != i['status']:
            actions.append(f'<form method="post" action="/incidents/{int(i["id"])}/status"><input type="hidden" name="status" value="{target}">'
                           f'<button type="submit"{" class=secondary" if target != "acknowledged" else ""}>{label}</button></form>')
    if engine.config.model.configured and i['analysis_status'] not in ('pending', 'running'):
        actions.append(f'<form method="post" action="/incidents/{int(i["id"])}/analyse"><button type="submit" class="secondary">Ask the model again</button></form>')
    parts.append('<div class="actions">' + ''.join(actions) + '</div></section>')

    parts.append(f'<section><h2>Evidence <span class="count">{len(evidence)}</span></h2>')
    if evidence:
        parts.append('<div class="scroll"><table><thead><tr><th scope="col">Time</th><th scope="col">From</th><th scope="col">What</th>'
                     '<th scope="col">Address</th><th scope="col">Original</th></tr></thead><tbody>')
        for e in evidence:
            parts.append(f'<tr><td>{esc(time.strftime("%d %b %H:%M:%S", time.localtime(e["time"])).lstrip("0"))}</td><td>{esc(e["source"])}</td>'
                         f'<td>{esc(e["detail"])}</td><td class="ip">{esc(e["src_ip"] or "—")}</td><td><code class="raw">{esc(e["raw"])}</code></td></tr>')
        parts.append('</tbody></table></div>')
        if i['event_count'] > len(evidence):
            parts.append(f'<p class="quiet">Showing the first {len(evidence)} of {i["event_count"]}.</p>')
    parts.append('</section>')
    return page(i['title'], viewer, ''.join(parts), refresh=i['analysis_status'] in ('pending', 'running'))


def save_upload(engine, content_type: str, body: bytes) -> str:
    """Save the uploaded file into the uploads folder; returns its name. Raises ValueError with a reason."""
    if not content_type.lower().startswith('multipart/form-data'):
        raise ValueError('That was not a file upload.')
    message = email.parser.BytesParser(policy=email.policy.HTTP).parsebytes(
        b'Content-Type: ' + content_type.encode('latin-1') + b'\r\nMIME-Version: 1.0\r\n\r\n' + body)
    for part in message.iter_parts():
        filename = part.get_filename()
        if not filename:
            continue
        data = part.get_payload(decode=True) or b''
        if not data:
            raise ValueError('The file was empty.')
        safe = re.sub(r'[^A-Za-z0-9._-]+', '_', os.path.basename(filename.replace('\\', '/')))[:80].lstrip('.') or 'upload.log'
        folder = os.path.join(engine.config.data_dir, 'uploads')
        os.makedirs(folder, exist_ok=True)
        name = time.strftime('%Y%m%d-%H%M%S-') + safe
        path = os.path.join(folder, name)
        with open(path + '.part', 'wb') as handle:
            handle.write(data)
        os.replace(path + '.part', path)
        return safe
    raise ValueError('No file was chosen.')


def make_handler(engine, clock=time.time):
    gate_key = engine.config.gate_key

    class Handler(BaseHTTPRequestHandler):
        server_version = 'home-soc-soc'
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

        def _message(self, status: int, title: str, text: str, viewer: str = ''):
            body = f'<section><h2>{esc(title)}</h2><p>{esc(text)}</p><p><a href="/">← All incidents</a></p></section>'
            self._send(status, page(title, viewer or '—', body))

        def _viewer(self):
            if not gate_key or not hmac.compare_digest(self.headers.get('x-homesoc-gate-key', '').encode(), gate_key.encode()):
                return None
            user = self.headers.get('x-homesoc-user', '')
            return urllib.parse.unquote(self.headers.get('x-homesoc-name', '')) or user or None

        def _gate(self):
            viewer = self._viewer()
            if viewer is None:
                if not gate_key:
                    self._message(503, 'Not set up', 'SOC_GATE_KEY is not set. Run ./setup.sh again, then docker compose up -d.')
                else:
                    self._message(403, 'Open this through Home SOC', 'Sign in at the front door and open the SOC assistant from there.')
            return viewer

        def do_HEAD(self):
            self.do_GET()

        def do_GET(self):
            parts = urllib.parse.urlsplit(self.path)
            path = parts.path
            if path == '/healthz':
                return self._send(200, 'ok\n', 'text/plain; charset=utf-8')
            if path in STATIC:
                body = resources.files('soc').joinpath('static', path.rsplit('/', 1)[1]).read_text('utf-8')
                return self._send(200, body, STATIC[path], {'Cache-Control': 'max-age=3600'})
            viewer = self._gate()
            if viewer is None:
                return None
            query = urllib.parse.parse_qs(parts.query)
            if path == '/':
                status = query.get('status', ['open'])[0]
                status = status if status in dict(STATUS_TABS) else 'open'
                notice = query.get('added', [''])[0]
                notice = f'Added {notice[:80]}. It is read within a minute; new incidents show up below.' if notice else ''
                return self._send(200, render_home(engine, viewer, clock(), status, notice))
            match = re.fullmatch(r'/incidents/(\d{1,12})', path)
            if match:
                incident = engine.store.incident(int(match.group(1)))
                if incident:
                    return self._send(200, render_incident(engine, viewer, incident, clock()))
            return self._message(404, 'Not found', 'There is nothing at this address.', viewer)

        def do_POST(self):
            path = urllib.parse.urlsplit(self.path).path
            viewer = self._gate()
            if viewer is None:
                return None
            if self.headers.get('sec-fetch-site', 'same-origin') not in ('same-origin', 'none'):
                return self._message(403, 'Refused', 'That request came from another site.', viewer)
            try:
                length = int(self.headers.get('content-length') or 0)
            except ValueError:
                length = -1
            limit = UPLOAD_MAX if path == '/upload' else 4096
            if length < 0 or length > limit:
                self.close_connection = True
                return self._message(413, 'Too large', f'The most is {limit // 1024 // 1024 or 1} MB. For bigger logs, use the soc-inbox folder.', viewer)
            body = self.rfile.read(length)
            if path == '/upload':
                try:
                    name = save_upload(engine, self.headers.get('content-type', ''), body)
                except ValueError as error:
                    return self._message(400, 'Not added', str(error), viewer)
                log.info('%s uploaded %s', viewer, name)
                engine.kick()
                return self._send(303, '', extra={'Location': '/?added=' + urllib.parse.quote(name)})
            match = re.fullmatch(r'/incidents/(\d{1,12})/(status|analyse)', path)
            if match:
                incident_id = int(match.group(1))
                if match.group(2) == 'status':
                    status = urllib.parse.parse_qs(body.decode('utf-8', errors='replace')).get('status', [''])[0]
                    if status in STATUS_WORDS and engine.store.set_status(incident_id, status, viewer):
                        log.info('%s marked incident %d %s', viewer, incident_id, status)
                else:
                    engine.reanalyse(incident_id)
                return self._send(303, '', extra={'Location': f'/incidents/{incident_id}'})
            return self._message(404, 'Not found', 'There is nothing at this address.', viewer)

    return Handler


def serve(engine, host='0.0.0.0', port=8000):
    server = ThreadingHTTPServer((host, port), make_handler(engine))
    server.daemon_threads = True
    log.info('SOC page on :%d', port)
    return server
