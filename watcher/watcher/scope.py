"""Which addresses the watcher may scan.

The scope comes from WATCHER_SCOPE in .env: a comma-separated list of private IPv4 networks or
addresses. Anything else is refused, so a typo can never point the watcher at someone else's network.
"""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass

PRIVATE = [ipaddress.ip_network(n) for n in ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16')]
CGNAT = ipaddress.ip_network('100.64.0.0/10')
MAX_ADDRESSES = 4096


class ScopeError(ValueError):
    """The scope can't be used. The message says why, in words for the person running it."""


@dataclass(frozen=True)
class Scope:
    networks: tuple = ()
    excludes: tuple = ()
    error: str = ''
    raw: str = ''

    @property
    def configured(self) -> bool:
        return bool(self.networks) and not self.error

    @property
    def size(self) -> int:
        return sum(n.num_addresses for n in self.networks)

    def targets(self) -> list:
        return [str(n) for n in self.networks]

    def exclude_list(self) -> list:
        return [str(n) for n in self.excludes]

    def contains(self, address: str) -> bool:
        try:
            ip = ipaddress.ip_address(address)
        except ValueError:
            return False
        if ip.version != 4:
            return False
        if any(ip in n for n in self.excludes):
            return False
        return any(ip in n for n in self.networks)


def _split(text: str) -> list:
    return [part.strip() for part in (text or '').replace(';', ',').replace(' ', ',').split(',') if part.strip()]


def _network(entry: str) -> ipaddress.IPv4Network:
    try:
        network = ipaddress.ip_network(entry, strict=False)
    except ValueError:
        raise ScopeError(f'"{entry}" is not a network or address (write it like 192.168.1.0/24).') from None
    if network.version != 4:
        raise ScopeError(f'"{entry}" is IPv6. The watcher scans IPv4 home networks only.')
    return network


def _allowed(network, allow_cgnat: bool) -> bool:
    if any(network.subnet_of(p) for p in PRIVATE):
        return True
    return allow_cgnat and network.subnet_of(CGNAT)


def parse(text: str, exclude: str = '', allow_cgnat: bool = False) -> Scope:
    """Read a scope. Raises ScopeError with the reason when any part of it is refused."""
    networks = []
    for entry in _split(text):
        network = _network(entry)
        if network.is_loopback:
            raise ScopeError(f'"{entry}" is this machine itself (loopback), not your network.')
        if network.is_link_local:
            raise ScopeError(f'"{entry}" is link-local, not a home network range.')
        if not _allowed(network, allow_cgnat):
            if network.subnet_of(CGNAT):
                raise ScopeError(f'"{entry}" is a carrier (CGNAT) range. Set WATCHER_ALLOW_CGNAT=1 only if it is really yours.')
            raise ScopeError(f'"{entry}" is not a private address. The watcher only scans 10.x, 172.16-31.x and 192.168.x networks.')
        networks.append(network)
    networks = list(ipaddress.collapse_addresses(networks))
    total = sum(n.num_addresses for n in networks)
    if total > MAX_ADDRESSES:
        raise ScopeError(f'The scope covers {total} addresses; the most is {MAX_ADDRESSES} (a /20). Use your home subnet, like 192.168.1.0/24.')
    excludes = list(ipaddress.collapse_addresses(_network(e) for e in _split(exclude)))
    return Scope(networks=tuple(networks), excludes=tuple(excludes), raw=text or '')


def from_env(env) -> Scope:
    """The scope from the environment. Never raises: a refused scope comes back with .error set."""
    text = env.get('WATCHER_SCOPE', '')
    try:
        return parse(text, env.get('WATCHER_EXCLUDE', ''), env.get('WATCHER_ALLOW_CGNAT', '') == '1')
    except ScopeError as error:
        return Scope(error=str(error), raw=text)
