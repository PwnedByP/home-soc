"""What the watcher remembers, in one SQLite file on its data volume."""
from __future__ import annotations

import sqlite3
import threading
import time

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS scans (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  started_at REAL NOT NULL,
  finished_at REAL,
  trigger TEXT NOT NULL,
  status TEXT NOT NULL,          -- running, ok, failed
  hosts INTEGER NOT NULL DEFAULT 0,
  open_ports INTEGER NOT NULL DEFAULT 0,
  new_findings INTEGER NOT NULL DEFAULT 0,
  baseline INTEGER NOT NULL DEFAULT 0,
  note TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS devices (
  ip TEXT PRIMARY KEY,
  name TEXT NOT NULL DEFAULT '',
  first_seen REAL NOT NULL,
  last_seen REAL NOT NULL,
  seen_by TEXT NOT NULL DEFAULT ''   -- scan, dns, or both
);
CREATE TABLE IF NOT EXISTS known_ports (
  ip TEXT NOT NULL,
  port INTEGER NOT NULL,
  proto TEXT NOT NULL,
  service TEXT NOT NULL DEFAULT '',
  product TEXT NOT NULL DEFAULT '',
  version TEXT NOT NULL DEFAULT '',
  first_seen REAL NOT NULL,
  last_seen REAL NOT NULL,
  PRIMARY KEY (ip, port, proto)
);
CREATE TABLE IF NOT EXISTS findings (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  kind TEXT NOT NULL,              -- new-device, new-port
  ip TEXT NOT NULL,
  port INTEGER,
  proto TEXT,
  detail TEXT NOT NULL DEFAULT '',
  scan_id INTEGER NOT NULL,
  created_at REAL NOT NULL,
  status TEXT NOT NULL DEFAULT 'open',   -- open, acknowledged
  acked_at REAL,
  acked_by TEXT
);
"""


class Store:
    def __init__(self, path: str):
        self.path = path
        self._lock = threading.Lock()
        self._db = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        self._db.row_factory = sqlite3.Row
        self._db.execute('PRAGMA journal_mode=WAL')
        self._db.executescript(SCHEMA)
        # A scan cut short by a restart never finished: say so instead of showing it as running forever.
        self._db.execute("UPDATE scans SET status='failed', finished_at=started_at, note='Stopped part-way (the watcher restarted).' WHERE status='running'")

    def close(self):
        with self._lock:
            self._db.close()

    def _all(self, sql, args=()):
        with self._lock:
            return [dict(r) for r in self._db.execute(sql, args).fetchall()]

    def _one(self, sql, args=()):
        rows = self._all(sql, args)
        return rows[0] if rows else None

    # Baseline: the first successful scan only learns the network; findings start after it.
    def baseline_done(self) -> bool:
        return self._one("SELECT value FROM meta WHERE key='baseline'") is not None

    # Scans
    def start_scan(self, trigger: str, now: float | None = None) -> int:
        with self._lock:
            cursor = self._db.execute("INSERT INTO scans (started_at, trigger, status) VALUES (?, ?, 'running')",
                                      (now or time.time(), trigger))
            return cursor.lastrowid

    def finish_scan(self, scan_id: int, *, status: str, hosts=0, open_ports=0, new_findings=0, baseline=False,
                    note='', now: float | None = None):
        with self._lock:
            self._db.execute('UPDATE scans SET finished_at=?, status=?, hosts=?, open_ports=?, new_findings=?, baseline=?, note=? WHERE id=?',
                             (now or time.time(), status, hosts, open_ports, new_findings, int(baseline), note, scan_id))
            if status == 'ok' and baseline:
                self._db.execute("INSERT OR IGNORE INTO meta (key, value) VALUES ('baseline', ?)", (str(scan_id),))

    def recent_scans(self, limit=10):
        return self._all('SELECT * FROM scans ORDER BY id DESC LIMIT ?', (limit,))

    def last_scan(self):
        return self._one('SELECT * FROM scans ORDER BY id DESC LIMIT 1')

    # Devices and ports
    def device(self, ip: str):
        return self._one('SELECT * FROM devices WHERE ip=?', (ip,))

    def devices(self):
        return self._all('SELECT * FROM devices ORDER BY last_seen DESC, ip')

    def ports_for(self, ip: str):
        return self._all('SELECT * FROM known_ports WHERE ip=? ORDER BY port', (ip,))

    def all_ports(self):
        return self._all('SELECT * FROM known_ports ORDER BY ip, port')

    def known_port(self, ip: str, port: int, proto: str) -> bool:
        return self._one('SELECT 1 AS x FROM known_ports WHERE ip=? AND port=? AND proto=?', (ip, port, proto)) is not None

    def see_device(self, ip: str, seen_by: str, name: str = '', now: float | None = None):
        now = now or time.time()
        with self._lock:
            row = self._db.execute('SELECT seen_by, name FROM devices WHERE ip=?', (ip,)).fetchone()
            if row is None:
                self._db.execute('INSERT INTO devices (ip, name, first_seen, last_seen, seen_by) VALUES (?, ?, ?, ?, ?)',
                                 (ip, name, now, now, seen_by))
                return
            sources = set(filter(None, row['seen_by'].split('+'))) | {seen_by}
            self._db.execute('UPDATE devices SET last_seen=?, seen_by=?, name=? WHERE ip=?',
                             (now, '+'.join(sorted(sources)), name or row['name'], ip))

    def see_port(self, ip: str, port: int, proto: str, info: dict, now: float | None = None):
        now = now or time.time()
        with self._lock:
            self._db.execute(
                """INSERT INTO known_ports (ip, port, proto, service, product, version, first_seen, last_seen)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                   ON CONFLICT (ip, port, proto) DO UPDATE SET last_seen=excluded.last_seen,
                     service=CASE WHEN excluded.service != '' THEN excluded.service ELSE service END,
                     product=CASE WHEN excluded.product != '' THEN excluded.product ELSE product END,
                     version=CASE WHEN excluded.version != '' THEN excluded.version ELSE version END""",
                (ip, port, proto, info.get('service', ''), info.get('product', ''), info.get('version', ''), now, now))

    # Findings
    def add_finding(self, kind: str, ip: str, scan_id: int, detail: str = '', port=None, proto=None, now: float | None = None) -> int:
        with self._lock:
            cursor = self._db.execute('INSERT INTO findings (kind, ip, port, proto, detail, scan_id, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)',
                                      (kind, ip, port, proto, detail, scan_id, now or time.time()))
            return cursor.lastrowid

    def findings(self, status: str | None = None, limit=200):
        if status:
            return self._all('SELECT * FROM findings WHERE status=? ORDER BY id DESC LIMIT ?', (status, limit))
        return self._all('SELECT * FROM findings ORDER BY id DESC LIMIT ?', (limit,))

    def findings_after(self, after_id: int, limit=500):
        """Findings newer than after_id, oldest first: what the SOC assistant hasn't seen yet."""
        return self._all('SELECT id, kind, ip, port, proto, detail, created_at, status FROM findings WHERE id > ? ORDER BY id LIMIT ?',
                         (after_id, limit))

    def acknowledge(self, finding_id: int, by: str, now: float | None = None) -> bool:
        with self._lock:
            cursor = self._db.execute("UPDATE findings SET status='acknowledged', acked_at=?, acked_by=? WHERE id=? AND status='open'",
                                      (now or time.time(), by, finding_id))
            return cursor.rowcount == 1
