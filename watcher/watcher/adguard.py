"""Devices the DNS filter has heard from: a phone asleep during the scan still asks for DNS during the day."""
from __future__ import annotations

import base64
import json
import re
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone

PAGE = 500
MAX_PAGES = 40


class AdguardError(RuntimeError):
    pass


def parse_time(text: str):
    """AdGuard's times are RFC 3339 with nanoseconds; Python wants at most microseconds and no 'Z'."""
    match = re.match(r'^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(\.\d+)?(Z|[+-]\d\d:\d\d)?$', text or '')
    if not match:
        return None
    base, fraction, zone = match.groups()
    fraction = (fraction or '')[:7]
    zone = '+00:00' if zone in (None, 'Z') else zone
    try:
        return datetime.fromisoformat(base + fraction + zone)
    except ValueError:
        return None


def _get(url: str, auth: str, timeout: float):
    request = urllib.request.Request(url, headers={'Authorization': 'Basic ' + base64.b64encode(auth.encode()).decode(),
                                                   'User-Agent': 'home-soc-watcher'})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return json.loads(response.read().decode('utf-8'))
    except urllib.error.HTTPError as error:
        if error.code in (401, 403):
            raise AdguardError("the DNS filter refused the watcher's sign-in (ADGUARD_GATE_AUTH).") from None
        raise AdguardError(f'the DNS filter answered {error.code}.') from None
    except (urllib.error.URLError, TimeoutError, OSError, ValueError) as error:
        raise AdguardError(f"couldn't reach the DNS filter ({getattr(error, 'reason', error)}).") from None


def recent_clients(base: str, auth: str, hours: int = 24, now: datetime | None = None, get=_get, timeout: float = 10.0) -> dict:
    """{ip: name} for every client in the query log over the last `hours` hours."""
    if not auth:
        raise AdguardError('ADGUARD_GATE_AUTH is not set, so the watcher can\'t read the DNS filter\'s log.')
    since = (now or datetime.now(timezone.utc)) - timedelta(hours=hours)
    clients = {}
    older_than = ''
    for _ in range(MAX_PAGES):
        query = {'limit': PAGE}
        if older_than:
            query['older_than'] = older_than
        page = get(base.rstrip('/') + '/control/querylog?' + urllib.parse.urlencode(query), auth, timeout)
        entries = page.get('data') or []
        reached_start = False
        for entry in entries:
            when = parse_time(entry.get('time', ''))
            if when is not None and when < since:
                reached_start = True
                break
            ip = str(entry.get('client') or '')
            if not ip:
                continue
            name = str((entry.get('client_info') or {}).get('name') or '')
            if ip not in clients or (name and not clients[ip]):
                clients[ip] = name
        older_than = page.get('oldest') or ''
        if reached_start or len(entries) < PAGE or not older_than:
            break
    return clients
