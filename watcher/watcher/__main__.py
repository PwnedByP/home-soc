"""python -m watcher [serve | scan | check-scope]"""
from __future__ import annotations

import argparse
import logging
import os
import signal
import sys
import threading

from . import scope as scopes
from .core import Config, Watcher
from .schedule import Scheduler
from .store import Store


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog='python -m watcher', description='Home SOC network watcher.')
    parser.add_argument('command', nargs='?', default='serve', choices=['serve', 'scan', 'check-scope'],
                        help='serve the page and run scans on schedule (default); scan once now; or check WATCHER_SCOPE')
    args = parser.parse_args(argv)
    logging.basicConfig(level=os.environ.get('WATCHER_LOG_LEVEL', 'INFO').upper(),
                        format='%(asctime)s [watcher] %(message)s', datefmt='%Y-%m-%d %H:%M:%S', stream=sys.stdout)

    scope = scopes.from_env(os.environ)
    if args.command == 'check-scope':
        if scope.error:
            print(f'Refused: {scope.error}')  # stdout, so setup.sh can show it
            return 1
        if not scope.configured:
            print('No scope set: the watcher will stay idle until WATCHER_SCOPE is set.')
            return 0
        excluded = f', skipping {", ".join(scope.exclude_list())}' if scope.excludes else ''
        print(f'OK: {", ".join(scope.targets())} ({scope.size} addresses{excluded}).')
        return 0

    config = Config.from_env()
    os.makedirs(config.data_dir, exist_ok=True)
    store = Store(os.path.join(config.data_dir, 'watcher.db'))
    watcher = Watcher(store, config, scope)
    if scope.error:
        logging.error('Scope refused, not scanning: %s', scope.error)
    elif not scope.configured:
        logging.warning('No scope set (WATCHER_SCOPE), not scanning.')

    if args.command == 'scan':
        row = watcher.scan('command line')
        if row is None:
            print('No scan: ' + (scope.error or ('no scope set (WATCHER_SCOPE).' if not scope.configured else 'another scan is already running.')),
                  file=sys.stderr)
            return 1
        print(f'Scan {row["id"]}: {row["status"]}, {row["hosts"]} devices, {row["open_ports"]} open ports, '
              f'{row["new_findings"]} new findings. {row["note"]}'.strip())
        return 0 if row['status'] == 'ok' else 1

    from .web import serve
    if not config.gate_key:
        logging.warning('WATCHER_GATE_KEY is not set: the page will refuse everyone until setup.sh sets it.')
    scheduler = Scheduler(watcher, config.scan_at, config.first_scan_delay)
    server = serve(watcher, scheduler, port=config.port)
    def stop(*_):
        # shutdown() waits for serve_forever(), which runs on this thread: ask from another one.
        scheduler.stop()
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, stop)
    scheduler.start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        scheduler.stop()
        server.server_close()
        store.close()
    return 0


if __name__ == '__main__':
    sys.exit(main())
