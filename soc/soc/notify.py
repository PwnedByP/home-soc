"""Telling someone about a new incident: an ntfy topic or a webhook. Only the title, severity and a link go out,
never the evidence."""
from __future__ import annotations

import json
import urllib.error
import urllib.request

PRIORITY = {'low': '2', 'medium': '3', 'high': '5'}


class NotifyError(RuntimeError):
    pass


def _send(request, timeout=10):
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            response.read(1024)
    except urllib.error.HTTPError as error:
        raise NotifyError(f'answered {error.code}') from None
    except (urllib.error.URLError, TimeoutError, OSError) as error:
        raise NotifyError(f"couldn't reach it ({getattr(error, 'reason', error)})") from None


def ntfy(url: str, incident: dict, link: str, token: str = '', send=_send):
    headers = {'Title': f'Home SOC: {incident["severity"]} incident', 'Priority': PRIORITY.get(incident['severity'], '3'),
               'Tags': 'warning', 'User-Agent': 'home-soc-soc'}
    if link:
        headers['Click'] = link
    if token:
        headers['Authorization'] = 'Bearer ' + token
    body = incident['title'] + (f'\n{link}' if link else '')
    send(urllib.request.Request(url, data=body.encode('utf-8'), headers=headers, method='POST'))


def webhook(url: str, incident: dict, link: str, send=_send):
    body = {'source': 'home-soc', 'id': incident['id'], 'title': incident['title'], 'severity': incident['severity'],
            'techniques': incident['techniques'], 'link': link, 'text': f'Home SOC ({incident["severity"]}): {incident["title"]}'}
    send(urllib.request.Request(url, data=json.dumps(body).encode('utf-8'),
                                headers={'Content-Type': 'application/json', 'User-Agent': 'home-soc-soc'}, method='POST'))
