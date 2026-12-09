"""python -m soc [serve | once | check-model | export [--days N] [--evidence]]"""
from __future__ import annotations

import argparse
import json
import logging
import os
import signal
import sys
import threading

from . import export, llm
from .engine import Config, Engine
from .store import Store


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog='python -m soc', description='Home SOC assistant.')
    parser.add_argument('command', nargs='?', default='serve', choices=['serve', 'once', 'check-model', 'export'],
                        help='serve the pages and watch the sources (default); one pass over the sources and the model queue; '
                             'ask the model one test question; or print incidents and sources as JSON')
    parser.add_argument('--days', type=int, default=7, help='export: also list incidents closed in the last N days (default 7)')
    parser.add_argument('--evidence', action='store_true', help='export: add up to 20 evidence events to each incident')
    args = parser.parse_args(argv)
    config = Config.from_env()

    if args.command == 'export':
        if not 0 <= args.days <= 365:
            parser.error('--days must be between 0 and 365')
        try:
            data = export.build(os.path.join(config.data_dir, 'soc.db'), days=args.days, evidence=args.evidence,
                                public_url=config.public_url)
        except export.ExportError as error:
            print(error, file=sys.stderr)
            return 1
        json.dump(data, sys.stdout, ensure_ascii=False, indent=2)
        sys.stdout.write('\n')
        return 0

    logging.basicConfig(level=os.environ.get('SOC_LOG_LEVEL', 'INFO').upper(), format='%(asctime)s [soc] %(message)s',
                        datefmt='%Y-%m-%d %H:%M:%S', stream=sys.stdout)

    if args.command == 'check-model':
        if not config.model.configured:
            print('No model set (SOC_LLM_URL and SOC_LLM_MODEL): the SOC assistant runs on rules alone.')
            return 0
        sample = {'title': 'Test: SSH brute force from 192.0.2.10', 'severity': 'medium', 'event_count': 12,
                  'summary': '12 failed SSH sign-ins from 192.0.2.10 within a minute (a test question, not a real incident).',
                  'first_seen': 0, 'last_seen': 60, 'candidates': ['T1110.001', 'T1110.003', 'T1021.004']}
        try:
            answer = llm.analyse(config.model, sample, [])
        except llm.ModelError as error:
            print(f'The model did not answer: {error}')
            return 1
        print(f'OK: {config.model.model} answered ({", ".join(answer["techniques"]) or "no technique"}): {answer["summary"]}')
        if not config.model.local:
            print('Note: this model is not on your network, so incident evidence will be sent to it.')
        return 0

    os.makedirs(os.path.join(config.data_dir, 'uploads'), exist_ok=True)
    store = Store(os.path.join(config.data_dir, 'soc.db'))
    engine = Engine(store, config)

    if args.command == 'once':
        created = engine.cycle()
        analysed = engine.analyse_pending() if config.model.configured else 0
        counts = store.counts_by_status()
        print(f'{len(created)} new incidents, {analysed} analysed; open {counts.get("open", 0)}, '
              f'acknowledged {counts.get("acknowledged", 0)}, false positives {counts.get("false-positive", 0)}.')
        for incident_id in created:
            i = store.incident(incident_id)
            print(f'  #{i["id"]} {i["severity"]}: {i["title"]} [{", ".join(i["techniques"]) or "no technique"}]')
        store.close()
        return 0

    from .web import serve
    if not config.gate_key:
        logging.warning('SOC_GATE_KEY is not set: the pages will refuse everyone until setup.sh sets it.')
    if config.model.configured:
        logging.info('Model: %s at %s%s', config.model.model, config.model.url, '' if config.model.local else ' (NOT on your network)')
    else:
        logging.info('No model set: rules and ATT&CK mapping only.')
    server = serve(engine, port=config.port)

    def stop(*_):
        engine.stop()
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, stop)
    engine.start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        engine.stop()
        server.server_close()
        store.close()
    return 0


if __name__ == '__main__':
    sys.exit(main())
