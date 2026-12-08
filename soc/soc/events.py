"""Events, and the parsers that turn log lines into them.

Everything parsed here is untrusted: a username in an SSH log is whatever the attacker typed. Parsers keep
fields short and never interpret them; the page escapes them and the model is told they are data.
"""
from __future__ import annotations

import json
import re
import time
from dataclasses import dataclass, field
from datetime import datetime

MAX_FIELD = 200
MAX_RAW = 500


@dataclass
class Event:
    time: float
    source: str          # authlog, windows, alert, dns, watcher, frontdoor
    kind: str            # ssh-failed, ssh-accepted, dns-blocked-phishing, ...
    src_ip: str = ''
    user: str = ''
    host: str = ''
    domain: str = ''
    detail: str = ''
    raw: str = ''
    extra: dict = field(default_factory=dict)
    id: int | None = None

    def __post_init__(self):
        for name in ('src_ip', 'user', 'host', 'domain', 'detail'):
            setattr(self, name, clean(getattr(self, name)))
        self.raw = clean(self.raw, MAX_RAW)
        # Node and some tools write an IPv4 address as ::ffff:1.2.3.4; keep one spelling so counts and rules agree.
        if self.src_ip.lower().startswith('::ffff:') and '.' in self.src_ip:
            self.src_ip = self.src_ip[7:]


def clean(value, limit: int = MAX_FIELD) -> str:
    text = '' if value is None else str(value)
    text = ''.join(ch if ch.isprintable() else ' ' for ch in text)
    return text[:limit].strip()


# --- Time -------------------------------------------------------------------------------------------------

MONTHS = {m: i for i, m in enumerate(('Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'), 1)}


def parse_iso(text: str):
    """RFC 3339 / ISO 8601, with any number of fraction digits, 'Z' or an offset. Epoch seconds or None."""
    match = re.match(r'^\s*(\d{4}-\d\d-\d\d)[T ](\d\d:\d\d:\d\d)(\.\d+)?\s*(Z|[+-]\d\d:?\d\d)?', text or '')
    if not match:
        return None
    day, clock, fraction, zone = match.groups()
    stamp = f'{day}T{clock}{(fraction or "")[:7]}'
    if not zone:
        try:
            return datetime.fromisoformat(stamp).timestamp()  # local time
        except ValueError:
            return None
    if zone == 'Z':
        zone = '+00:00'
    elif ':' not in zone:
        zone = zone[:3] + ':' + zone[3:]
    try:
        return datetime.fromisoformat(stamp + zone).timestamp()
    except ValueError:
        return None


def parse_syslog_time(month: str, day: str, clock: str, now: float | None = None):
    """'Dec  8 10:00:01' has no year: this year, or last year if that would be in the future."""
    now = now or time.time()
    year = datetime.fromtimestamp(now).year
    try:
        hour, minute, second = (int(p) for p in clock.split(':'))
        stamp = datetime(year, MONTHS[month], int(day), hour, minute, second).timestamp()
    except (KeyError, ValueError):
        return None
    if stamp > now + 86400:
        stamp = datetime(year - 1, MONTHS[month], int(day), hour, minute, second).timestamp()
    return stamp


def parse_any_time(value, default: float):
    if isinstance(value, dict) and 'value' in value:  # PowerShell sometimes nests it
        return parse_any_time(value['value'], default)
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return float(value) / (1000 if value > 1e11 else 1)
    text = str(value or '')
    ms = re.match(r'^/Date\((\d+)', text)  # PowerShell 5's ConvertTo-Json
    if ms:
        return int(ms.group(1)) / 1000
    return parse_iso(text) or default


# --- Linux auth.log (sshd) ----------------------------------------------------------------------------------

SYSLOG_PREFIX = re.compile(r'^(?:(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<clock>\d\d:\d\d:\d\d)|(?P<iso>\d{4}-\d\d-\d\dT\S+))\s+(?P<host>\S+)\s+(?P<prog>[\w./-]+)(?:\[\d+\])?:\s*(?P<msg>.*)$')
SSH_FAILED = re.compile(r'^Failed (?:password|publickey|keyboard-interactive/pam|none) for (?:(?P<invalid>invalid user) )?(?P<user>.*?) from (?P<ip>[0-9a-fA-F.:]+) port \d+')
SSH_ACCEPTED = re.compile(r'^Accepted (?P<method>password|publickey|keyboard-interactive/pam) for (?P<user>\S+) from (?P<ip>[0-9a-fA-F.:]+) port \d+')


def parse_authlog_line(line: str, now: float | None = None):
    match = SYSLOG_PREFIX.match(line.rstrip('\r\n'))
    if not match or not match.group('prog').endswith('sshd'):
        return None
    when = parse_iso(match.group('iso')) if match.group('iso') else parse_syslog_time(match.group('mon'), match.group('day'), match.group('clock'), now)
    if when is None:
        return None
    message, host = match.group('msg'), match.group('host')
    found = SSH_FAILED.match(message)
    if found:
        return Event(when, 'authlog', 'ssh-failed', src_ip=found.group('ip'), user=found.group('user'), host=host,
                     detail=f'SSH sign-in failed for {"unknown user " if found.group("invalid") else ""}"{clean(found.group("user"), 40)}"', raw=line)
    found = SSH_ACCEPTED.match(message)
    if found:
        return Event(when, 'authlog', 'ssh-accepted', src_ip=found.group('ip'), user=found.group('user'), host=host,
                     detail=f'SSH sign-in succeeded for "{clean(found.group("user"), 40)}" ({found.group("method")})', raw=line)
    return None  # "Invalid user" lines are followed by a "Failed ... invalid user" line: counting both would double up


# --- Windows Security log, exported as JSON -----------------------------------------------------------------

WINDOWS_KINDS = {4625: 'win-logon-failed', 4624: 'win-logon', 4720: 'win-user-created', 4732: 'win-admin-added',
                 4728: 'win-admin-added', 4756: 'win-admin-added', 1102: 'win-log-cleared'}
WINDOWS_TEXT = {'win-logon-failed': 'Windows sign-in failed', 'win-logon': 'Windows sign-in',
                'win-user-created': 'A Windows account was created', 'win-admin-added': 'An account was added to a privileged group',
                'win-log-cleared': 'The Windows Security log was cleared'}


def _message_field(message: str, label: str) -> str:
    """The last non-empty value of 'Label:' in an event message (4625 lists the subject first, the target last)."""
    values = [v.strip() for v in re.findall(rf'{re.escape(label)}:[ \t]*([^\r\n]*)', message or '')]
    values = [v for v in values if v and v != '-']
    return values[-1] if values else ''


def parse_windows_record(record: dict, now: float):
    try:
        event_id = int(record.get('Id') or record.get('EventID') or record.get('EventId') or 0)
    except (TypeError, ValueError):
        return None
    kind = WINDOWS_KINDS.get(event_id)
    if not kind:
        return None
    message = str(record.get('Message') or '')
    when = parse_any_time(record.get('TimeCreated') or record.get('TimeGenerated') or record.get('time'), now)
    ip = _message_field(message, 'Source Network Address') or str(record.get('IpAddress') or '')
    user = _message_field(message, 'Account Name') or str(record.get('TargetUserName') or '')
    logon_type = _message_field(message, 'Logon Type')
    if kind == 'win-logon' and logon_type not in ('3', '10'):
        return None  # only network and remote-desktop sign-ins; local ones are noise
    host = str(record.get('MachineName') or record.get('Computer') or '')
    detail = WINDOWS_TEXT[kind] + (f' for "{clean(user, 40)}"' if user else '') + (f' (logon type {logon_type})' if logon_type else '')
    if ip in ('::1', '127.0.0.1'):
        ip = ''
    return Event(when, 'windows', kind, src_ip=ip, user=user, host=host, detail=detail,
                 raw=f'{event_id} ' + ' '.join(message.split())[:400], extra={'event_id': event_id})


# --- Generic alerts (any SIEM or IDS that can write JSON) ----------------------------------------------------

TECHNIQUE_ID = re.compile(r'^T\d{4}(?:\.\d{3})?$')


def _first(record: dict, *names):
    for name in names:
        value = record.get(name)
        if value not in (None, ''):
            return value
    return ''


def parse_alert_record(record: dict, now: float):
    title = _first(record, 'title', 'rule', 'name', 'alert', 'signature', 'message')
    if not title or not isinstance(title, (str, int, float)):
        return None
    techniques = record.get('techniques') or record.get('technique') or record.get('mitre') or []
    if isinstance(techniques, str):
        techniques = re.split(r'[,\s]+', techniques)
    if not isinstance(techniques, list):
        techniques = []
    techniques = sorted({str(t).strip().upper() for t in techniques if TECHNIQUE_ID.match(str(t).strip().upper())})
    severity = str(_first(record, 'severity', 'level', 'priority')).lower()
    return Event(parse_any_time(_first(record, 'time', 'timestamp', '@timestamp', 'date'), now), 'alert', 'alert',
                 src_ip=_first(record, 'src_ip', 'source_ip', 'src', 'source'), user=_first(record, 'user', 'username'),
                 host=_first(record, 'host', 'hostname', 'dst_ip', 'dest_ip'), detail=title,
                 raw=json.dumps(record, ensure_ascii=False)[:MAX_RAW], extra={'severity': severity, 'techniques': techniques})


# --- Files: work out what a file is from its contents ---------------------------------------------------------

def decode(data: bytes) -> str:
    if data.startswith(b'\xff\xfe') or data.startswith(b'\xfe\xff'):
        return data.decode('utf-16', errors='replace')
    if data.startswith(b'\xef\xbb\xbf'):
        data = data[3:]
    return data.decode('utf-8', errors='replace')


def _records(text: str):
    """A JSON array, one JSON object, or JSON lines."""
    stripped = text.strip()
    if not stripped:
        return []
    try:
        loaded = json.loads(stripped)
        if isinstance(loaded, list):
            return [r for r in loaded if isinstance(r, dict)]
        if isinstance(loaded, dict):
            return [loaded]
    except json.JSONDecodeError:
        pass
    records = []
    for line in stripped.splitlines():
        line = line.strip()
        if line.startswith('{'):
            try:
                record = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(record, dict):
                records.append(record)
    return records


def is_json(text: str) -> bool:
    return text.lstrip()[:1] in ('{', '[')


def parse_json_text(text: str, now: float | None = None) -> list:
    now = now or time.time()
    events = []
    for record in _records(text):
        is_windows = any(k in record for k in ('Id', 'EventID', 'EventId')) and ('Message' in record or 'TimeCreated' in record)
        event = parse_windows_record(record, now) if is_windows else parse_alert_record(record, now)
        if event:
            events.append(event)
    return events


def parse_lines(lines, now: float | None = None) -> list:
    now = now or time.time()
    return [e for e in (parse_authlog_line(line, now) for line in lines) if e]
