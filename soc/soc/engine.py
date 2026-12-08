"""The loop: pull from every source, keep what's new, run the rules, queue model analysis, notify."""
from __future__ import annotations

import logging
import os
import re
import threading
import time
import urllib.parse
from dataclasses import dataclass, field

from . import attack, llm, notify, rules
from .sources import AdguardSource, FileSource, FrontdoorSource, SourceError, WatcherSource
from .store import SEVERITY, Store

log = logging.getLogger('soc')

DEFAULT_RARE_TLDS = 'zip,mov,tk,ml,ga,cf,gq,top,icu,cyou,sbs,bond,monster,rest,cam'


def _int(env, name, default, low, high):
    try:
        return min(max(int(env.get(name, default)), low), high)
    except ValueError:
        return default


def tool_url(public_url: str, port: int) -> str:
    """The front door's address with another port: where people open this tool."""
    parts = urllib.parse.urlsplit(public_url or '')
    if not parts.hostname:
        return ''
    host = f'[{parts.hostname}]' if ':' in parts.hostname else parts.hostname
    return f'{parts.scheme}://{host}:{port}/'


@dataclass(frozen=True)
class Config:
    data_dir: str = '/data'
    inbox: str = '/inbox'
    port: int = 8000
    poll_seconds: int = 60
    gate_key: str = ''
    adguard_url: str = 'http://adguard:80'
    adguard_auth: str = ''
    watcher_url: str = 'http://watcher:8000'
    watcher_key: str = ''
    frontdoor_events: str = '/events/frontdoor.jsonl'
    rare_tlds: tuple = tuple(DEFAULT_RARE_TLDS.split(','))
    dns_spike_min: int = 1000
    settings: rules.Settings = field(default_factory=rules.Settings)
    model: llm.ModelConfig = field(default_factory=llm.ModelConfig)
    notify_min: str = 'medium'
    ntfy_url: str = ''
    ntfy_token: str = ''
    webhook_url: str = ''
    public_url: str = ''

    @classmethod
    def from_env(cls, env=None):
        env = os.environ if env is None else env
        notify_min = env.get('SOC_NOTIFY_MIN', 'medium').strip().lower()
        return cls(
            data_dir=env.get('SOC_DATA_DIR', '/data'), inbox=env.get('SOC_INBOX', '/inbox'),
            port=_int(env, 'SOC_PORT', 8000, 1, 65535), poll_seconds=_int(env, 'SOC_POLL_SECONDS', 60, 5, 3600),
            gate_key=env.get('SOC_GATE_KEY', '').strip(),
            adguard_url=env.get('SOC_ADGUARD_URL', 'http://adguard:80'), adguard_auth=env.get('ADGUARD_GATE_AUTH', ''),
            watcher_url=env.get('SOC_WATCHER_URL', 'http://watcher:8000'), watcher_key=env.get('WATCHER_GATE_KEY', '').strip(),
            frontdoor_events=env.get('SOC_FRONTDOOR_EVENTS', '/events/frontdoor.jsonl'),
            rare_tlds=tuple(t.strip() for t in (env.get('SOC_RARE_TLDS') or DEFAULT_RARE_TLDS).split(',') if t.strip()),
            dns_spike_min=_int(env, 'SOC_DNS_SPIKE_MIN', 1000, 10, 10_000_000),
            settings=rules.Settings(brute_threshold=_int(env, 'SOC_BRUTE_THRESHOLD', 10, 2, 10000),
                                    brute_window=_int(env, 'SOC_BRUTE_WINDOW', 60, 5, 86400)),
            model=llm.ModelConfig(url=env.get('SOC_LLM_URL', '').strip(), model=env.get('SOC_LLM_MODEL', '').strip(),
                                  key=env.get('SOC_LLM_KEY', '').strip(), timeout=_int(env, 'SOC_LLM_TIMEOUT', 180, 10, 1800)),
            notify_min=notify_min if notify_min in SEVERITY else 'medium',
            ntfy_url=env.get('SOC_NTFY_URL', '').strip(), ntfy_token=env.get('SOC_NTFY_TOKEN', '').strip(),
            webhook_url=env.get('SOC_WEBHOOK_URL', '').strip(),
            public_url=tool_url(env.get('HOMESOC_PUBLIC_URL', ''), _int(env, 'HOMESOC_SOC_PORT', 8083, 1, 65535)))


class Engine:
    def __init__(self, store: Store, config: Config, sources=None, analyse=llm.analyse, clock=time.time):
        self.store = store
        self.config = config
        self.sources = sources if sources is not None else [
            AdguardSource(config.adguard_url, config.adguard_auth, config.rare_tlds, config.dns_spike_min),
            WatcherSource(config.watcher_url, config.watcher_key),
            FrontdoorSource(config.frontdoor_events),
            FileSource([config.inbox, os.path.join(config.data_dir, 'uploads')]),
        ]
        self._analyse = analyse
        self._clock = clock
        self._cycle_lock = threading.Lock()
        self._wake = threading.Event()
        self._work = threading.Event()
        self.stopped = threading.Event()
        self.last_cycle = None

    # One pass over every source
    def cycle(self) -> list:
        """Returns the incidents created in this pass (ids)."""
        with self._cycle_lock:
            now = self._clock()
            new_events = []
            for source in self.sources:
                if not source.configured:
                    continue
                try:
                    found, cursor = source.pull(self.store, now)
                except (SourceError, OSError, ValueError, KeyError) as error:
                    self.store.source_error(source.name, str(error), now)
                    log.warning('%s: %s', source.label, error)
                    continue
                added = self.store.add_events(found, now)
                self.store.source_ok(source.name, cursor, len(added), now)
                new_events.extend(added)
            created = []
            for found in rules.evaluate(self.store, new_events, self.config.settings):
                incident_id, is_new = self.store.upsert_incident(found, now)
                if is_new:
                    created.append(incident_id)
                    log.info('Incident %d (%s): %s', incident_id, found.severity, found.title)
                    if self.config.model.configured:
                        self.store.queue_analysis(incident_id)
                        self._work.set()
                    self._notify(incident_id)
            if new_events:
                log.info('%d new events, %d new incidents', len(new_events), len(created))
            self.last_cycle = now
            return created

    def _notify(self, incident_id: int):
        incident = self.store.incident(incident_id)
        if SEVERITY[incident['severity']] < SEVERITY[self.config.notify_min] or incident['notified']:
            return
        link = f'{self.config.public_url}incidents/{incident_id}' if self.config.public_url else ''
        sent = False
        for kind, target in (('ntfy', self.config.ntfy_url), ('webhook', self.config.webhook_url)):
            if not target:
                continue
            try:
                if kind == 'ntfy':
                    notify.ntfy(target, incident, link, self.config.ntfy_token)
                else:
                    notify.webhook(target, incident, link)
                sent = True
                self.store.source_ok('notify-' + kind, None, 0, self._clock())
            except notify.NotifyError as error:
                self.store.source_error('notify-' + kind, str(error), self._clock())
                log.warning('Notification (%s) failed: %s', kind, error)
        if sent:
            self.store.mark_notified(incident_id)

    # The model's work: one incident at a time, off the main loop
    def analyse_pending(self) -> int:
        done = 0
        while not self.stopped.is_set():
            incident_id = self.store.next_pending_analysis()
            if incident_id is None:
                return done
            incident = self.store.incident(incident_id)
            try:
                answer = self._analyse(self.config.model, incident, self.store.evidence(incident_id, llm.MAX_EVIDENCE))
            except llm.ModelError as error:
                self.store.set_analysis(incident_id, None, error=str(error))
                log.warning('Model analysis of incident %d failed: %s', incident_id, error)
            else:
                # The model may only choose among the rule's candidates; if it picks none, the rule's own pick stands.
                techniques = answer['techniques'] or incident['rule_techniques']
                self.store.set_analysis(incident_id, answer, techniques)
                log.info('Incident %d analysed by %s: %s', incident_id, answer['model'], ', '.join(techniques) or 'no technique')
            done += 1
        return done

    def reanalyse(self, incident_id: int) -> bool:
        if not self.config.model.configured or self.store.incident(incident_id) is None:
            return False
        self.store.queue_analysis(incident_id)
        self._work.set()
        return True

    def kick(self):
        """Look at the sources now (after an upload) instead of waiting for the timer."""
        self._wake.set()

    # Threads
    def start(self):
        threading.Thread(target=self._loop, name='ingest', daemon=True).start()
        threading.Thread(target=self._model_loop, name='model', daemon=True).start()

    def stop(self):
        self.stopped.set()
        self._wake.set()
        self._work.set()

    def _loop(self):
        last_prune = 0.0
        while not self.stopped.is_set():
            try:
                self.cycle()
                if self._clock() - last_prune > 86400:
                    self.store.prune()
                    last_prune = self._clock()
            except Exception:  # keep watching even if one pass hits something unexpected
                log.exception('A pass over the sources failed')
            self._wake.wait(self.config.poll_seconds)
            self._wake.clear()

    def _model_loop(self):
        self._work.set()  # anything left pending from before a restart
        while not self.stopped.is_set():
            self._work.wait(300)
            self._work.clear()
            if self.config.model.configured:
                try:
                    self.analyse_pending()
                except Exception:
                    log.exception('Model analysis failed')


def technique_view(ids) -> list:
    return attack.describe(ids)


SAFE_NAME = re.compile(r'[^A-Za-z0-9._-]+')
