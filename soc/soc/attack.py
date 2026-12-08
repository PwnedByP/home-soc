"""The bundled ATT&CK technique list. Nothing outside it gets a name; the model can't add to it."""
from __future__ import annotations

import json
from importlib import resources

_TECHNIQUES = json.loads(resources.files('soc').joinpath('attack.json').read_text('utf-8'))['techniques']


def known(technique_id: str) -> bool:
    return technique_id in _TECHNIQUES


def name(technique_id: str) -> str:
    entry = _TECHNIQUES.get(technique_id)
    return entry['name'] if entry else ''


def tactics(technique_id: str) -> list:
    entry = _TECHNIQUES.get(technique_id)
    return list(entry['tactics']) if entry else []


def url(technique_id: str) -> str:
    return 'https://attack.mitre.org/techniques/' + technique_id.replace('.', '/') + '/'


def describe(ids) -> list:
    """[{id, name, tactics, url}] for the page and the model; unknown IDs keep their ID and link only."""
    return [{'id': t, 'name': name(t), 'tactics': tactics(t), 'url': url(t)} for t in ids]
