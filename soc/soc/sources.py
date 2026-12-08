"""Where events come from: the DNS filter, the network watcher, the front door, and log files you give it.

Each source pulls only what is new since its cursor, which the store keeps."""
from __future__ import annotations

import base64
import json
import logging
import os
import statistics
import urllib.error
import urllib.parse
import urllib.request

from . import events as ev
from .events import Event

log = logging.getLogger('soc')

MAX_FILE = 200 * 1024 * 1024
CHUNK = 4 * 1024 * 1024


class SourceError(RuntimeError):
    pass


def get_json(url: str, headers: dict, timeout: float = 15.0):
    request = urllib.request.Request(url, headers={'User-Agent': 'home-soc-soc', **headers})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return json.loads(response.read().decode('utf-8'))
    except urllib.error.HTTPError as error:
        raise SourceError(f'answered {error.code}' + (' (check the key or password in .env)' if error.code in (401, 403) else '')) from None
    except (urllib.error.URLError, TimeoutError, OSError, ValueError) as error:
        raise SourceError(f"couldn't reach it ({getattr(error, 'reason', error)})") from None


# --- The DNS filter (AdGuard Home's query log) ---------------------------------------------------------------

class AdguardSource:
    name = 'dns'
    label = 'DNS filter'
    PAGE = 500
    MAX_PAGES = 40

    def __init__(self, base: str, auth: str, rare_tlds=(), spike_min: int = 1000, spike_factor: float = 5.0, get=get_json):
        self.base = base.rstrip('/')
        self.auth = auth
        self.rare_tlds = {t.strip('.').lower() for t in rare_tlds if t.strip('.')}
        self.spike_min = spike_min
        self.spike_factor = spike_factor
        self._get = get

    @property
    def configured(self) -> bool:
        return bool(self.auth)

    def _headers(self):
        return {'Authorization': 'Basic ' + base64.b64encode(self.auth.encode()).decode()}

    def _list_kinds(self) -> dict:
        """{filter list id: ('phishing' | 'malware', list name)} from the DNS filter's own list of blocklists."""
        status = self._get(self.base + '/control/filtering/status', self._headers())
        kinds = {}
        for item in status.get('filters') or []:
            text = f'{item.get("name", "")} {item.get("url", "")}'.lower()
            kind = 'phishing' if 'phish' in text else 'malware' if ('urlhaus' in text or 'malware' in text) else ''
            if kind:
                kinds[int(item.get('id', 0))] = (kind, str(item.get('name', '')))
        return kinds

    def pull(self, store, now: float) -> tuple:
        cursor = float(store.cursor(self.name) or 0) or now - 3600  # the first time: the last hour
        lists = self._list_kinds()
        entries, older_than, newest = [], '', cursor
        for _ in range(self.MAX_PAGES):
            query = {'limit': self.PAGE, **({'older_than': older_than} if older_than else {})}
            page = self._get(self.base + '/control/querylog?' + urllib.parse.urlencode(query), self._headers())
            data = page.get('data') or []
            reached = False
            for entry in data:
                when = ev.parse_iso(entry.get('time', ''))
                if when is None:
                    continue
                if when <= cursor:
                    reached = True
                    break
                entries.append((when, entry))
                newest = max(newest, when)
            older_than = page.get('oldest') or ''
            if reached or len(data) < self.PAGE or not older_than:
                break

        found, counts, rare_seen = [], {}, set()
        for when, entry in entries:
            client = str(entry.get('client') or '')
            domain = str((entry.get('question') or {}).get('name') or '').rstrip('.').lower()
            if not client or not domain:
                continue
            counts[(client, int(when // 3600))] = counts.get((client, int(when // 3600)), 0) + 1
            reason = str(entry.get('reason') or '')
            if reason.startswith('FilteredBlackList'):
                for rule in entry.get('rules') or []:
                    kind = lists.get(int(rule.get('filter_list_id') or 0))
                    if kind:
                        found.append(Event(when, 'dns', f'dns-blocked-{kind[0]}', src_ip=client, domain=domain,
                                           detail=f'{domain} blocked ({kind[1]})', raw=f'{client} {domain} {reason} {rule.get("text", "")}',
                                           extra={'list': kind[1]}))
                        break
            elif not reason.startswith('Filtered') and domain.rsplit('.', 1)[-1] in self.rare_tlds and (client, domain) not in rare_seen:
                rare_seen.add((client, domain))
                found.append(Event(when, 'dns', 'dns-rare-tld', src_ip=client, domain=domain, detail=f'looked up {domain}',
                                   raw=f'{client} {domain}'))
        store.add_dns_counts(counts)
        found.extend(self._spikes(store, {key for key in counts}))
        return found, repr(newest)

    def _spikes(self, store, touched) -> list:
        spikes = []
        for client, hour in sorted(touched):
            current = store.dns_count(client, hour)
            history = store.dns_hours(client, hour, 24)
            if len(history) < 6:
                continue  # not enough history to know what's normal for this device
            usual = statistics.median(history)
            if current > max(self.spike_min, self.spike_factor * usual):
                spikes.append(Event(hour * 3600.0, 'dns', 'dns-spike', src_ip=client,
                                    detail=f'{client} made {current} DNS queries in one hour; it usually makes about {int(usual)}',
                                    raw=f'{client} hour {hour} {current} queries'))
        return spikes  # the fingerprint keeps one spike event per device per hour


# --- The network watcher's findings ---------------------------------------------------------------------------

class WatcherSource:
    name = 'watcher'
    label = 'Network watcher'

    def __init__(self, base: str, key: str, get=get_json):
        self.base = base.rstrip('/')
        self.key = key
        self._get = get

    @property
    def configured(self) -> bool:
        return bool(self.key)

    def pull(self, store, now: float) -> tuple:
        after = int(store.cursor(self.name) or 0)
        rows = self._get(f'{self.base}/api/findings?after={after}', {'X-HomeSOC-Gate-Key': self.key, 'X-HomeSOC-User': 'soc'})
        found = []
        for row in rows.get('findings') or []:
            after = max(after, int(row['id']))
            kind = {'new-device': 'watcher-new-device', 'new-port': 'watcher-new-port'}.get(row.get('kind'))
            if not kind:
                continue
            found.append(Event(float(row.get('created_at') or now), 'watcher', kind, src_ip=row.get('ip', ''), detail=row.get('detail', ''),
                               raw=json.dumps(row)[:ev.MAX_RAW], extra={'port': row.get('port'), 'finding': row['id']}))
        return found, str(after)


# --- The front door's failed sign-ins ---------------------------------------------------------------------------

class FrontdoorSource:
    name = 'frontdoor'
    label = 'Front door sign-ins'

    def __init__(self, path: str):
        self.path = path

    @property
    def configured(self) -> bool:
        return bool(self.path)

    def pull(self, store, now: float) -> tuple:
        try:
            info = os.stat(self.path)
        except FileNotFoundError:
            return [], store.cursor(self.name)  # no failed sign-in yet
        inode, offset = _split_cursor(store.cursor(self.name))
        if inode != info.st_ino or info.st_size < offset:
            offset = 0  # the front door started a new file
        lines, offset = _read_lines(self.path, offset)
        found = []
        for line in lines:
            try:
                record = json.loads(line)
            except json.JSONDecodeError:
                continue
            if record.get('kind') == 'signin-failed':
                found.append(Event(ev.parse_any_time(record.get('time'), now), 'frontdoor', 'frontdoor-signin-failed',
                                   src_ip=record.get('ip', ''), user=record.get('user', ''),
                                   detail=f'Front door sign-in failed for "{ev.clean(record.get("user"), 40)}"', raw=line))
        return found, f'{info.st_ino}:{offset}'


def _split_cursor(text: str) -> tuple:
    try:
        inode, offset = text.split(':')
        return int(inode), int(offset)
    except ValueError:
        return 0, 0


def _read_lines(path: str, offset: int) -> tuple:
    """Whole lines from offset; a last line still being written is left for next time."""
    with open(path, 'rb') as handle:
        handle.seek(offset)
        data = handle.read(CHUNK)
    end = data.rfind(b'\n')
    if end < 0:
        return [], offset
    text = data[:end + 1].decode('utf-8', errors='replace')
    return [line for line in text.splitlines() if line.strip()], offset + end + 1


# --- Log files: the inbox folder and uploads ---------------------------------------------------------------------

class FileSource:
    """Reads every file in the folders it watches: auth.log-style files as they grow, JSON files once they stop changing."""
    label = 'Log files'
    SKIP = ('.gz', '.zip', '.xz', '.bz2', '.7z', '.tar', '.part', '.tmp')

    def __init__(self, folders):
        self.folders = [f for f in folders if f]
        self.name = 'files'

    @property
    def configured(self) -> bool:
        return bool(self.folders)

    def files(self) -> list:
        found = []
        for folder in self.folders:
            try:
                names = sorted(os.listdir(folder))
            except FileNotFoundError:
                continue
            for name in names:
                path = os.path.join(folder, name)
                if name.startswith('.') or name.lower().endswith(self.SKIP) or not os.path.isfile(path):
                    continue
                found.append(path)
        return found

    def pull(self, store, now: float) -> tuple:
        found, read = [], 0
        for path in self.files():
            try:
                events, cursor = self._read(path, store.cursor('file:' + path), now)
            except OSError as error:
                store.source_error('file:' + path, f"couldn't read it ({error.strerror or error})", now)
                continue
            if cursor is not None:
                store.source_ok('file:' + path, cursor, len(events), now)
                read += 1
            found.extend(events)
        return found, str(read)

    def _read(self, path: str, cursor: str, now: float) -> tuple:
        info = os.stat(path)
        state = json.loads(cursor) if cursor else {}
        if info.st_size > MAX_FILE:
            raise OSError(0, f'it is over {MAX_FILE // 1024 // 1024} MB')
        if state.get('ino') != info.st_ino or info.st_size < state.get('offset', 0):
            state = {'ino': info.st_ino, 'offset': 0}
        if info.st_size == state.get('offset') and state.get('whole') != 'waiting':
            return [], None
        with open(path, 'rb') as handle:
            head = handle.read(4096)
        whole = head.startswith((b'\xff\xfe', b'\xfe\xff')) or ev.is_json(ev.decode(head))
        if whole:
            # A JSON file is read in one go, once it has stopped growing (the next pass sees the same size).
            if state.get('size') != info.st_size:
                state.update(size=info.st_size, whole='waiting')
                return [], json.dumps(state)
            with open(path, 'rb') as handle:
                text = ev.decode(handle.read())
            state.update(offset=info.st_size, whole='done')
            return ev.parse_json_text(text, now), json.dumps(state)
        lines, offset = _read_lines(path, state['offset'])
        state.update(offset=offset, size=info.st_size)
        return ev.parse_lines(lines, now), json.dumps(state)
