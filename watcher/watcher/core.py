"""One scan: look at the network, compare with what the watcher already knows, and record what changed."""
from __future__ import annotations

import contextlib
import logging
import os
import re
import threading
import time
from dataclasses import dataclass

from . import adguard, nmap
from . import scope as scopes
from .store import Store

log = logging.getLogger('watcher')


@dataclass(frozen=True)
class Config:
    data_dir: str = '/data'
    port: int = 8000
    scan_at: str = '03:30'
    top_ports: int = 100
    first_scan_delay: int = 60
    adguard_url: str = 'http://adguard:80'
    adguard_auth: str = ''
    gate_key: str = ''

    @classmethod
    def from_env(cls, env=None):
        env = os.environ if env is None else env

        def number(name, default, low, high):
            try:
                return min(max(int(env.get(name, default)), low), high)
            except ValueError:
                return default

        scan_at = env.get('WATCHER_SCAN_AT', '03:30').strip()
        if not re.fullmatch(r'([01]\d|2[0-3]):[0-5]\d', scan_at):
            log.warning('WATCHER_SCAN_AT=%r is not HH:MM; using 03:30.', scan_at)
            scan_at = '03:30'
        return cls(data_dir=env.get('WATCHER_DATA_DIR', '/data'),
                   port=number('WATCHER_PORT', 8000, 1, 65535),
                   scan_at=scan_at,
                   top_ports=number('WATCHER_TOP_PORTS', 100, 1, 1000),
                   first_scan_delay=number('WATCHER_FIRST_SCAN_DELAY', 60, 0, 86400),
                   adguard_url=env.get('WATCHER_ADGUARD_URL', 'http://adguard:80'),
                   adguard_auth=env.get('ADGUARD_GATE_AUTH', ''),
                   gate_key=env.get('WATCHER_GATE_KEY', '').strip())


def describe_port(port: int, proto: str, info: dict) -> str:
    text = f'{port}/{proto}'
    if info.get('service'):
        text += f' {info["service"]}'
    software = ' '.join(v for v in (info.get('product', ''), info.get('version', '')) if v)
    return text + (f' ({software})' if software else '')


class Watcher:
    def __init__(self, store: Store, config: Config, scope: scopes.Scope,
                 run=nmap.run, clients=adguard.recent_clients, clock=time.time):
        self.store = store
        self.config = config
        self.scope = scope
        self._run = run
        self._clients = clients
        self._clock = clock
        self._lock = threading.Lock()

    @property
    def scanning(self) -> bool:
        return self._lock.locked()

    def scan_in_background(self, trigger: str) -> bool:
        """Start a scan on its own thread. False if one is already running or the scope can't be used."""
        if not self.scope.configured or self.scanning:
            return False
        threading.Thread(target=self.scan, args=(trigger,), name='scan', daemon=True).start()
        return True

    def scan(self, trigger: str = 'manual'):
        """Run one scan. Returns the scan's row, or None when it didn't run (no usable scope, or one already running)."""
        if not self.scope.configured:
            log.warning('Not scanning: %s', self.scope.error or 'no scope set (WATCHER_SCOPE).')
            return None
        if not self._lock.acquire(blocking=False):
            return None
        try:
            with _process_lock(self.store.path + '.scan-lock') as held:
                if not held:
                    log.warning('Not scanning: another scan is already running.')
                    return None
                return self._scan(trigger)
        finally:
            self._lock.release()

    def _scan(self, trigger: str):
        store, now = self.store, self._clock()
        scan_id = store.start_scan(trigger, now)
        baseline = not store.baseline_done()
        log.info('Scan %d started (%s%s) on %s', scan_id, trigger, ', baseline' if baseline else '', ', '.join(self.scope.targets()))
        try:
            found = nmap.parse(self._run(nmap.scan_command(self.scope.targets(), self.scope.exclude_list(), self.config.top_ports)))
        except nmap.NmapError as error:
            log.error('Scan %d failed: %s', scan_id, error)
            store.finish_scan(scan_id, status='failed', note=str(error), now=self._clock())
            return store.last_scan()
        found = {ip: ports for ip, ports in found.items() if self.scope.contains(ip)}

        notes = []
        try:
            heard = {ip: name for ip, name in self._clients(self.config.adguard_url, self.config.adguard_auth).items()
                     if self.scope.contains(ip)}
        except adguard.AdguardError as error:
            heard = {}
            notes.append(f'DNS devices skipped: {error}')
            log.warning('Scan %d: %s', scan_id, error)

        new_findings = 0
        for ip in sorted(set(found) | set(heard), key=_ip_key):
            ports = found.get(ip, {})
            known_device = store.device(ip) is not None
            new_ports = {key: info for key, info in ports.items() if not store.known_port(ip, *key)}
            if new_ports and not baseline:
                new_ports = self._versions(ip, new_ports)
            if not known_device and not baseline:
                if ports:
                    detail = 'Open ports: ' + ', '.join(describe_port(p, proto, info) for (p, proto), info in sorted(new_ports.items()))
                else:
                    detail = 'Seen asking the DNS filter for addresses; no open ports found.'
                if heard.get(ip):
                    detail = f'Calls itself "{heard[ip]}". ' + detail
                store.add_finding('new-device', ip, scan_id, detail, now=now)
                new_findings += 1
            elif known_device and not baseline:
                for (port, proto), info in sorted(new_ports.items()):
                    store.add_finding('new-port', ip, scan_id, describe_port(port, proto, info), port=port, proto=proto, now=now)
                    new_findings += 1
            sources = [s for s, present in (('scan', ip in found), ('dns', ip in heard)) if present]
            for source in sources:
                store.see_device(ip, source, heard.get(ip, ''), now=now)
            for (port, proto), info in ports.items():
                store.see_port(ip, port, proto, new_ports.get((port, proto), info), now=now)

        open_ports = sum(len(p) for p in found.values())
        hosts = len(set(found) | set(heard))
        if baseline:
            notes.insert(0, 'Baseline: the watcher learned your network. Changes from now on become findings.')
        store.finish_scan(scan_id, status='ok', hosts=hosts, open_ports=open_ports, new_findings=new_findings,
                          baseline=baseline, note=' '.join(notes), now=self._clock())
        log.info('Scan %d done: %d devices, %d open ports, %d new findings', scan_id, hosts, open_ports, new_findings)
        return store.last_scan()

    def _versions(self, ip: str, ports: dict) -> dict:
        """Ask the new ports what software answers. Best effort: a failure keeps nmap's guess from the port number."""
        try:
            detected = nmap.parse(self._run(nmap.version_command(ip, [p for p, _ in ports]), nmap.VERSION_TIMEOUT)).get(ip, {})
        except nmap.NmapError as error:
            log.warning('Version check on %s failed: %s', ip, error)
            return ports
        return {key: (detected.get(key) or info) for key, info in ports.items()}


@contextlib.contextmanager
def _process_lock(path: str):
    """One scan at a time across processes too (the server's schedule and `python -m watcher scan`)."""
    try:
        import fcntl
    except ImportError:  # not on Linux (the unit tests on another OS): the thread lock is enough there
        yield True
        return
    with open(path, 'w') as handle:
        try:
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            yield False
            return
        try:
            yield True
        finally:
            fcntl.flock(handle, fcntl.LOCK_UN)


def _ip_key(ip: str):
    return tuple(int(part) for part in ip.split('.')) if re.fullmatch(r'\d+\.\d+\.\d+\.\d+', ip) else (999, ip)
