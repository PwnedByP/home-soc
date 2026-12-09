"""python -m soc export: the SOC assistant's state as JSON, for dashboards, scripts and other tools.

It only reads. The database is opened with query_only, so nothing in it can change, and the running SOC assistant
carries on as usual. Evidence (the log lines and DNS queries behind an incident) is left out unless asked for.
"""
from __future__ import annotations

import json
import os
import sqlite3
import time
from datetime import datetime, timezone

VERSION = 1
SEVERITY_ORDER = {'high': 0, 'medium': 1, 'low': 2}
EVIDENCE_LIMIT = 20


class ExportError(Exception):
    pass


def stamp(seconds) -> str | None:
    if seconds is None:
        return None
    return datetime.fromtimestamp(float(seconds), timezone.utc).isoformat(timespec='seconds').replace('+00:00', 'Z')


def _open(path: str) -> sqlite3.Connection:
    if not os.path.isfile(path):
        raise ExportError(f'No database at {path} yet: start the SOC assistant first.')
    db = sqlite3.connect(path)
    db.row_factory = sqlite3.Row
    db.execute('PRAGMA query_only = ON')
    return db


def _incident(row: sqlite3.Row, public_url: str) -> dict:
    analysis = json.loads(row['analysis']) if row['analysis'] else None
    item = {
        'id': row['id'],
        'title': row['title'],
        'severity': row['severity'],
        'status': row['status'],
        'rule': row['rule'],
        'techniques': json.loads(row['techniques'] or '[]'),
        'event_count': row['event_count'],
        'first_seen': stamp(row['first_seen']),
        'last_seen': stamp(row['last_seen']),
        'closed_at': stamp(row['closed_at']),
        'summary': row['summary'],
        'explanation': None,
    }
    if analysis:
        item['explanation'] = {'summary': analysis.get('summary', ''), 'next_steps': analysis.get('next_steps', []),
                               'confidence': analysis.get('confidence', ''), 'model': analysis.get('model', '')}
    if public_url:
        item['url'] = f'{public_url}incidents/{row["id"]}'
    return item


def build(db_path: str, days: int = 7, evidence: bool = False, public_url: str = '', now: float | None = None) -> dict:
    """Open incidents, plus the ones closed in the last `days` days, worst first; each source's health; counts."""
    now = time.time() if now is None else now
    db = _open(db_path)
    try:
        rows = db.execute(
            "SELECT * FROM incidents WHERE status = 'open' OR (closed_at IS NOT NULL AND closed_at >= ?)",
            (now - days * 86400,)).fetchall()
        rows = sorted(rows, key=lambda r: (r['status'] != 'open', SEVERITY_ORDER.get(r['severity'], 9), -r['last_seen']))
        incidents = []
        for row in rows:
            item = _incident(row, public_url)
            if evidence:
                item['evidence'] = [dict(e) for e in db.execute(
                    'SELECT e.time, e.source, e.kind, e.src_ip, e.user, e.host, e.domain, e.detail FROM events e '
                    'JOIN incident_events ie ON ie.event_id = e.id WHERE ie.incident_id = ? ORDER BY e.time LIMIT ?',
                    (row['id'], EVIDENCE_LIMIT)).fetchall()]
                for e in item['evidence']:
                    e['time'] = stamp(e['time'])
            incidents.append(item)
        by_status = {r['status']: r['n'] for r in db.execute('SELECT status, COUNT(*) AS n FROM incidents GROUP BY status')}
        open_by_severity = {r['severity']: r['n'] for r in db.execute(
            "SELECT severity, COUNT(*) AS n FROM incidents WHERE status = 'open' GROUP BY severity")}
        sources = [{'name': s['name'], 'kind': 'file' if s['name'].startswith('file:') else 'source',
                    'last_ok': stamp(s['ok_at']), 'events': s['events'], 'error': s['error'] or '',
                    'error_at': stamp(s['error_at'])}
                   for s in db.execute('SELECT * FROM sources ORDER BY name')]
    except sqlite3.Error as error:
        raise ExportError(f'Could not read {db_path}: {error}') from error
    finally:
        db.close()
    return {
        'version': VERSION,
        'generated_at': stamp(now),
        'days': days,
        'evidence': evidence,
        'counts': {'by_status': by_status, 'open_by_severity': open_by_severity},
        'sources': sources,
        'incidents': incidents,
    }
