"""What the SOC assistant keeps, in one SQLite file on its data volume."""
from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
import time

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  time REAL NOT NULL, source TEXT NOT NULL, kind TEXT NOT NULL,
  src_ip TEXT NOT NULL DEFAULT '', user TEXT NOT NULL DEFAULT '', host TEXT NOT NULL DEFAULT '',
  domain TEXT NOT NULL DEFAULT '', detail TEXT NOT NULL DEFAULT '', raw TEXT NOT NULL DEFAULT '',
  extra TEXT NOT NULL DEFAULT '{}', ingested_at REAL NOT NULL,
  fingerprint TEXT NOT NULL UNIQUE       -- the same line read twice (a re-read file, a replay) counts once
);
CREATE INDEX IF NOT EXISTS events_kind_src_time ON events (kind, src_ip, time);
CREATE TABLE IF NOT EXISTS dns_hourly (client TEXT NOT NULL, hour INTEGER NOT NULL, count INTEGER NOT NULL, PRIMARY KEY (client, hour));
CREATE TABLE IF NOT EXISTS incidents (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  rule TEXT NOT NULL, key TEXT NOT NULL, title TEXT NOT NULL, severity TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'open',              -- open, acknowledged, false-positive
  first_seen REAL NOT NULL, last_seen REAL NOT NULL, event_count INTEGER NOT NULL DEFAULT 0,
  summary TEXT NOT NULL DEFAULT '',
  candidates TEXT NOT NULL DEFAULT '[]',             -- technique IDs the rule allows
  techniques TEXT NOT NULL DEFAULT '[]',             -- the ones shown: the rule's pick, or the model's
  rule_techniques TEXT NOT NULL DEFAULT '[]',        -- the rule's own pick, which stands when the model picks none
  analysis TEXT,                                     -- the model's answer, JSON
  analysis_status TEXT NOT NULL DEFAULT 'none',      -- none, pending, done, error
  analysis_error TEXT NOT NULL DEFAULT '',
  notified INTEGER NOT NULL DEFAULT 0,
  closed_by TEXT NOT NULL DEFAULT '', closed_at REAL,
  created_at REAL NOT NULL, updated_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS incidents_rule_key ON incidents (rule, key, last_seen);
CREATE TABLE IF NOT EXISTS incident_events (incident_id INTEGER NOT NULL, event_id INTEGER NOT NULL, PRIMARY KEY (incident_id, event_id));
CREATE TABLE IF NOT EXISTS sources (
  name TEXT PRIMARY KEY, cursor TEXT NOT NULL DEFAULT '', ok_at REAL, error TEXT NOT NULL DEFAULT '', error_at REAL, events INTEGER NOT NULL DEFAULT 0
);
"""

SEVERITY = {'low': 1, 'medium': 2, 'high': 3}
EVIDENCE_CAP = 500  # events linked to one incident; the count keeps going


class Store:
    def __init__(self, path: str):
        self.path = path
        self._lock = threading.Lock()
        self._db = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        self._db.row_factory = sqlite3.Row
        self._db.execute('PRAGMA journal_mode=WAL')
        self._db.executescript(SCHEMA)
        # An analysis cut short by a restart is asked again.
        self._db.execute("UPDATE incidents SET analysis_status='pending' WHERE analysis_status='running'")

    def close(self):
        with self._lock:
            self._db.close()

    def _all(self, sql, args=()):
        with self._lock:
            return [dict(r) for r in self._db.execute(sql, args).fetchall()]

    def _one(self, sql, args=()):
        rows = self._all(sql, args)
        return rows[0] if rows else None

    def _run(self, sql, args=()):
        with self._lock:
            return self._db.execute(sql, args)

    # Events
    def add_events(self, events, now: float | None = None) -> list:
        """Store events; returns the ones that were new (with .id set). Ones already stored are dropped."""
        now = now or time.time()
        added = []
        with self._lock:
            self._db.execute('BEGIN')
            try:
                for e in events:
                    print_ = hashlib.sha256(f'{e.source}|{e.kind}|{e.time:.6f}|{e.src_ip}|{e.domain}|{e.raw}|{e.detail}'.encode()).hexdigest()
                    cursor = self._db.execute(
                        'INSERT OR IGNORE INTO events (time, source, kind, src_ip, user, host, domain, detail, raw, extra, ingested_at, fingerprint) '
                        'VALUES (?,?,?,?,?,?,?,?,?,?,?,?)',
                        (e.time, e.source, e.kind, e.src_ip, e.user, e.host, e.domain, e.detail, e.raw, json.dumps(e.extra), now, print_))
                    if cursor.rowcount == 1:
                        e.id = cursor.lastrowid
                        added.append(e)
                self._db.execute('COMMIT')
            except BaseException:
                self._db.execute('ROLLBACK')
                raise
        return added

    def events_between(self, kinds, src_ip: str, since: float, until: float, limit=EVIDENCE_CAP):
        marks = ','.join('?' * len(kinds))
        return self._all(f'SELECT * FROM events WHERE kind IN ({marks}) AND src_ip=? AND time BETWEEN ? AND ? ORDER BY time LIMIT ?',
                         (*kinds, src_ip, since, until, limit))

    def count_between(self, kinds, src_ip: str, since: float, until: float) -> tuple:
        marks = ','.join('?' * len(kinds))
        row = self._one(f'SELECT COUNT(*) AS n, COUNT(DISTINCT user) AS users FROM events WHERE kind IN ({marks}) AND src_ip=? AND time BETWEEN ? AND ?',
                        (*kinds, src_ip, since, until))
        return row['n'], row['users']

    def event_count(self) -> int:
        return self._one('SELECT COUNT(*) AS n FROM events')['n']

    # DNS volume per device per hour
    def add_dns_counts(self, counts: dict):
        """{(client, hour): n}"""
        with self._lock:
            for (client, hour), n in counts.items():
                self._db.execute('INSERT INTO dns_hourly (client, hour, count) VALUES (?,?,?) ON CONFLICT (client, hour) DO UPDATE SET count=count+excluded.count',
                                 (client, hour, n))

    def dns_hours(self, client: str, before_hour: int, hours: int = 24) -> list:
        rows = self._all('SELECT count FROM dns_hourly WHERE client=? AND hour < ? AND hour >= ? ORDER BY hour', (client, before_hour, before_hour - hours))
        return [r['count'] for r in rows]

    def dns_count(self, client: str, hour: int) -> int:
        row = self._one('SELECT count FROM dns_hourly WHERE client=? AND hour=?', (client, hour))
        return row['count'] if row else 0

    # Incidents
    def upsert_incident(self, found, now: float | None = None) -> tuple:
        """Add the rule's finding to the open incident with the same rule and key seen in the last day, or start one.
        Returns (incident id, created)."""
        now = now or time.time()
        with self._lock:
            row = self._db.execute(
                "SELECT * FROM incidents WHERE rule=? AND key=? AND status != 'false-positive' AND last_seen >= ? ORDER BY id DESC LIMIT 1",
                (found.rule, found.key, found.first_seen - 86400)).fetchone()
            if row is None:
                cursor = self._db.execute(
                    """INSERT INTO incidents (rule, key, title, severity, first_seen, last_seen, summary, candidates, techniques,
                       rule_techniques, analysis_status, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                    (found.rule, found.key, found.title, found.severity, found.first_seen, found.last_seen, found.summary,
                     json.dumps(found.candidates), json.dumps(found.techniques), json.dumps(found.techniques), 'none', now, now))
                incident_id, created = cursor.lastrowid, True
            else:
                incident_id, created = row['id'], False
                severity = found.severity if SEVERITY[found.severity] > SEVERITY[row['severity']] else row['severity']
                # Worse than before: show it again even if it was acknowledged.
                status = 'open' if SEVERITY[found.severity] > SEVERITY[row['severity']] else row['status']
                self._db.execute(
                    """UPDATE incidents SET title=?, severity=?, status=?, first_seen=MIN(first_seen, ?), last_seen=MAX(last_seen, ?),
                       summary=?, candidates=?, techniques=CASE WHEN analysis_status='done' THEN techniques ELSE ? END,
                       rule_techniques=?, updated_at=? WHERE id=?""",
                    (found.title, severity, status, found.first_seen, found.last_seen, found.summary, json.dumps(found.candidates),
                     json.dumps(found.techniques), json.dumps(found.techniques), now, incident_id))
            for event_id in found.event_ids[:EVIDENCE_CAP]:
                self._db.execute('INSERT OR IGNORE INTO incident_events (incident_id, event_id) VALUES (?, ?)', (incident_id, event_id))
            count = self._db.execute('SELECT COUNT(*) FROM incident_events WHERE incident_id=?', (incident_id,)).fetchone()[0]
            self._db.execute('UPDATE incidents SET event_count=MAX(event_count, ?) WHERE id=?', (max(count, found.count), incident_id))
        return incident_id, created

    def incident(self, incident_id: int):
        return _decode(self._one('SELECT * FROM incidents WHERE id=?', (incident_id,)))

    def incidents(self, status: str | None = None, limit=200):
        if status:
            rows = self._all('SELECT * FROM incidents WHERE status=? ORDER BY last_seen DESC LIMIT ?', (status, limit))
        else:
            rows = self._all('SELECT * FROM incidents ORDER BY last_seen DESC LIMIT ?', (limit,))
        return [_decode(r) for r in rows]

    def counts_by_status(self) -> dict:
        return {r['status']: r['n'] for r in self._all('SELECT status, COUNT(*) AS n FROM incidents GROUP BY status')}

    def evidence(self, incident_id: int, limit=50):
        return self._all('SELECT e.* FROM events e JOIN incident_events ie ON ie.event_id=e.id WHERE ie.incident_id=? ORDER BY e.time LIMIT ?',
                         (incident_id, limit))

    def set_status(self, incident_id: int, status: str, by: str, now: float | None = None) -> bool:
        if status not in ('open', 'acknowledged', 'false-positive'):
            raise ValueError(status)
        closed_at = None if status == 'open' else (now or time.time())
        cursor = self._run('UPDATE incidents SET status=?, closed_by=?, closed_at=?, updated_at=? WHERE id=?',
                           (status, '' if status == 'open' else by, closed_at, now or time.time(), incident_id))
        return cursor.rowcount == 1

    def queue_analysis(self, incident_id: int):
        self._run("UPDATE incidents SET analysis_status='pending', analysis_error='' WHERE id=?", (incident_id,))

    def next_pending_analysis(self):
        row = self._one("SELECT id FROM incidents WHERE analysis_status='pending' ORDER BY id LIMIT 1")
        if row:
            self._run("UPDATE incidents SET analysis_status='running' WHERE id=?", (row['id'],))
        return row['id'] if row else None

    def set_analysis(self, incident_id: int, analysis: dict | None, techniques=None, error: str = ''):
        if error:
            self._run("UPDATE incidents SET analysis_status='error', analysis_error=? WHERE id=?", (error[:500], incident_id))
            return
        self._run("UPDATE incidents SET analysis_status='done', analysis=?, techniques=?, analysis_error='' WHERE id=?",
                  (json.dumps(analysis), json.dumps(techniques or []), incident_id))

    def mark_notified(self, incident_id: int):
        self._run('UPDATE incidents SET notified=1 WHERE id=?', (incident_id,))

    # Sources: where each one got to, and whether it is working
    def cursor(self, name: str) -> str:
        row = self._one('SELECT cursor FROM sources WHERE name=?', (name,))
        return row['cursor'] if row else ''

    def source_ok(self, name: str, cursor: str | None = None, events: int = 0, now: float | None = None):
        now = now or time.time()
        with self._lock:
            self._db.execute('INSERT OR IGNORE INTO sources (name) VALUES (?)', (name,))
            if cursor is not None:
                self._db.execute('UPDATE sources SET cursor=? WHERE name=?', (cursor, name))
            self._db.execute("UPDATE sources SET ok_at=?, error='', events=events+? WHERE name=?", (now, events, name))

    def source_error(self, name: str, error: str, now: float | None = None):
        with self._lock:
            self._db.execute('INSERT OR IGNORE INTO sources (name) VALUES (?)', (name,))
            self._db.execute('UPDATE sources SET error=?, error_at=? WHERE name=?', (error[:300], now or time.time(), name))

    def sources(self):
        return self._all('SELECT * FROM sources ORDER BY name')

    def prune(self, days: int = 30, now: float | None = None):
        """Drop old events that no incident points at, and old DNS counts."""
        cutoff = (now or time.time()) - days * 86400
        self._run('DELETE FROM events WHERE ingested_at < ? AND id NOT IN (SELECT event_id FROM incident_events)', (cutoff,))
        self._run('DELETE FROM dns_hourly WHERE hour < ?', (int(cutoff // 3600),))


def _decode(row):
    if row is None:
        return None
    for name in ('candidates', 'techniques', 'rule_techniques'):
        row[name] = json.loads(row[name] or '[]')
    row['analysis'] = json.loads(row['analysis']) if row.get('analysis') else None
    return row
