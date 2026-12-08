"""Rules: plain checks that group events into incidents. They also narrow which ATT&CK techniques may apply,
so the model (if there is one) only chooses among those, and without a model the rule's own pick stands."""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field

SEVERITIES = ('low', 'medium', 'high')

BRUTE = {
    # service: (failure kind, success kind, name, service techniques)
    'ssh': ('ssh-failed', 'ssh-accepted', 'SSH', ['T1021.004', 'T1133']),
    'windows': ('win-logon-failed', 'win-logon', 'Windows', ['T1021.001']),
    'frontdoor': ('frontdoor-signin-failed', '', 'Home SOC front door', []),
}
REMOTE_PORTS = {22: ('SSH', ['T1021.004', 'T1133']), 23: ('Telnet', ['T1133']), 3389: ('Remote Desktop', ['T1021.001', 'T1133']),
                5900: ('VNC', ['T1021.005', 'T1133']), 5800: ('VNC over the web', ['T1021.005', 'T1133'])}
WINDOWS_RULES = {
    'win-user-created': ('medium', 'A Windows account was created', ['T1136.001']),
    'win-admin-added': ('high', 'An account was added to a privileged Windows group', ['T1098']),
    'win-log-cleared': ('high', 'The Windows Security log was cleared', ['T1070.001']),
}


@dataclass
class Settings:
    brute_threshold: int = 10       # failed sign-ins from one address...
    brute_window: int = 60          # ...within this many seconds
    spray_users: int = 5            # this many usernames tried makes it password spraying
    rare_tld_domains: int = 3       # distinct domains in odd top-level domains in a day, per device


@dataclass
class Found:
    rule: str
    key: str
    title: str
    severity: str
    summary: str
    first_seen: float
    last_seen: float
    candidates: list
    techniques: list
    event_ids: list = field(default_factory=list)
    count: int = 0


HOME_NETWORKS = [ipaddress.ip_network(n) for n in ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '100.64.0.0/10',
                                                  '127.0.0.0/8', '169.254.0.0/16', 'fc00::/7', 'fe80::/10', '::1/128')]


def _where(ip: str) -> str:
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return ''
    # Not .is_private: Python counts documentation ranges like 203.0.113.0/24 as private.
    return 'your own network' if any(address.version == n.version and address in n for n in HOME_NETWORKS) else 'the internet'


def _names(rows, field_name='user', limit=5) -> str:
    seen = []
    for row in rows:
        value = row[field_name]
        if value and value not in seen:
            seen.append(value)
    shown = ', '.join(f'"{v}"' for v in seen[:limit])
    return shown + (f' and {len(seen) - limit} more' if len(seen) > limit else '')


def brute_force(store, events, settings: Settings) -> list:
    found = []
    for service, (fail_kind, ok_kind, label, service_techniques) in BRUTE.items():
        by_ip = {}
        for e in events:
            if e.kind == fail_kind and e.src_ip:
                by_ip.setdefault(e.src_ip, []).append(e.time)
        for ip, times in by_ip.items():
            hits = [t for t in sorted(times) if store.count_between([fail_kind], ip, t - settings.brute_window, t)[0] >= settings.brute_threshold]
            if not hits:
                continue
            # The incident covers this address's attempts over the last day, not just the minute that crossed the line.
            end = max(times)
            start = end - 86400
            failures = store.events_between([fail_kind], ip, start, end)
            total, users = store.count_between([fail_kind], ip, start, end)
            successes = store.events_between([ok_kind], ip, start, end + 3600) if ok_kind else []
            # Spraying: many accounts, a try or two each. Many tries at a few accounts is password guessing.
            spraying = users >= settings.spray_users and total <= 2 * users
            technique = 'T1110.003' if spraying else 'T1110.001'
            candidates = ['T1110.001', 'T1110.003', 'T1110', *service_techniques] + (['T1078'] if ok_kind else [])
            picks = [technique] + (['T1078'] if successes else [])
            hosts = _names(failures, 'host', 3)
            where = _where(ip)
            summary = (f'{total} failed {label} sign-ins from {ip}' + (f' ({where})' if where else '') +
                       (f' to {hosts}' if hosts else '') + f', trying {users} username{"s" if users != 1 else ""} ({_names(failures)})'
                       f', with at least {settings.brute_threshold} inside {settings.brute_window} seconds.')
            if successes:
                summary += f' Then {len(successes)} sign-in{"s" if len(successes) != 1 else ""} from the same address succeeded, as {_names(successes)}: check that account now.'
            title = (f'{label} {"password spraying" if spraying else "brute force"} from {ip}' +
                     (', then a successful sign-in' if successes else ''))
            found.append(Found(f'brute-{service}', ip, title, 'high' if successes else 'medium', summary, failures[0]['time'],
                               max(end, successes[-1]['time'] if successes else end), candidates, picks,
                               [r['id'] for r in failures + successes], total + len(successes)))
    return found


def blocked_domains(store, events, settings: Settings) -> list:
    found = []
    for e in events:
        if e.kind == 'dns-blocked-phishing':
            found.append(Found('phishing-domain', f'{e.src_ip}:{e.domain}', f'Phishing site blocked for {e.src_ip}: {e.domain}', 'medium',
                               f'{e.src_ip} asked for {e.domain}, which is on a phishing blocklist ({e.extra.get("list", "a phishing list")}). '
                               'The DNS filter blocked it. Someone on that device may have clicked a link in an email or message; '
                               'ask them, and if they typed a password on a page like it, change that password.',
                               e.time, e.time, ['T1566.002', 'T1204.001'], ['T1566.002'], [e.id], 1))
        elif e.kind == 'dns-blocked-malware':
            found.append(Found('malware-domain', f'{e.src_ip}:{e.domain}', f'Malware site blocked for {e.src_ip}: {e.domain}', 'high',
                               f'{e.src_ip} asked for {e.domain}, which is on a malware blocklist ({e.extra.get("list", "a malware list")}). '
                               'The DNS filter blocked it. A program on that device may be trying to download something, '
                               'or the device may already be infected; check it.',
                               e.time, e.time, ['T1105', 'T1204.001', 'T1071.001'], ['T1105'], [e.id], 1))
    return found


def dns_patterns(store, events, settings: Settings) -> list:
    found = []
    for e in events:
        if e.kind == 'dns-spike':
            found.append(Found('dns-spike', e.src_ip, f'Unusual amount of DNS from {e.src_ip}', 'low', e.detail + '. '
                               'Updates and backups can do this; so can malware talking to its server or guessing domain names.',
                               e.time, e.time, ['T1071.004', 'T1568.002'], ['T1071.004'], [e.id], 1))
    rare = {}
    for e in events:
        if e.kind == 'dns-rare-tld' and e.src_ip:
            rare.setdefault(e.src_ip, []).append(e)
    for client, items in rare.items():
        until = max(i.time for i in items)
        rows = store.events_between(['dns-rare-tld'], client, until - 86400, until)
        domains = {r['domain'] for r in rows}
        if len(domains) >= settings.rare_tld_domains:
            found.append(Found('rare-tld', client, f'{client} looked up {len(domains)} domains in unusual top-level domains', 'low',
                               f'{client} looked up {_names(rows, "domain", 6)} in the last day. These top-level domains are cheap and '
                               'often used for short-lived scam and malware sites. Often harmless, but worth a look if the device acts oddly.',
                               rows[0]['time'], until, ['T1071.004', 'T1568.002'], [], [r['id'] for r in rows], len(rows)))
    return found


def watcher_findings(store, events, settings: Settings) -> list:
    found = []
    for e in events:
        if e.kind == 'watcher-new-device':
            found.append(Found('new-device', e.src_ip, f'New device on the network: {e.src_ip}', 'low',
                               f'The network watcher saw {e.src_ip} for the first time. {e.detail} If nobody in the house knows it, '
                               'find it in your router\'s list of connected devices.',
                               e.time, e.time, ['T1200'], [], [e.id], 1))
        elif e.kind == 'watcher-new-port':
            port = int(e.extra.get('port') or 0)
            service, techniques = REMOTE_PORTS.get(port, ('', []))
            if service:
                found.append(Found('new-remote-port', f'{e.src_ip}:{port}', f'{service} newly open on {e.src_ip}', 'medium',
                                   f'The network watcher found {e.detail} newly open on {e.src_ip}. Remote access that nobody set up '
                                   'on purpose can be a way in; if it is not yours, turn it off on that device.',
                                   e.time, e.time, techniques, techniques[:1], [e.id], 1))
            else:
                found.append(Found('new-port', f'{e.src_ip}:{port}', f'New open port on {e.src_ip}: {e.detail}', 'low',
                                   f'The network watcher found {e.detail} newly open on {e.src_ip}. Usually a new app or setting; '
                                   'check it is one you expect.', e.time, e.time, [], [], [e.id], 1))
    return found


def windows_changes(store, events, settings: Settings) -> list:
    found = []
    for e in events:
        rule = WINDOWS_RULES.get(e.kind)
        if rule:
            severity, title, techniques = rule
            on = f' on {e.host}' if e.host else ''
            found.append(Found(e.kind, f'{e.host}:{e.user}', title + on + (f': {e.user}' if e.user else ''), severity,
                               e.detail + on + '. If nobody you know did this, treat the computer as compromised.',
                               e.time, e.time, techniques, techniques, [e.id], 1))
    return found


def external_alerts(store, events, settings: Settings) -> list:
    found = []
    for e in events:
        if e.kind != 'alert':
            continue
        level = e.extra.get('severity', '')
        severity = 'high' if level in ('critical', 'high', '1', '2') else 'medium' if level in ('medium', 'warning', 'warn', '3') else 'low'
        techniques = list(e.extra.get('techniques') or [])
        found.append(Found('alert', f'{e.detail}:{e.src_ip}', e.detail, severity,
                           f'An alert from another tool: "{e.detail}"' + (f' from {e.src_ip}' if e.src_ip else '') +
                           (f' on {e.host}' if e.host else '') + '.', e.time, e.time, techniques, techniques, [e.id], 1))
    return found


RULES = [brute_force, blocked_domains, dns_patterns, watcher_findings, windows_changes, external_alerts]


def evaluate(store, events, settings: Settings | None = None) -> list:
    settings = settings or Settings()
    found = []
    for rule in RULES:
        found.extend(rule(store, events, settings))
    return found
