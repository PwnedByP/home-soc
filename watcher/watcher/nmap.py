"""Running nmap and reading what it found.

Scans are TCP connect scans (-sT): no raw sockets, so the container needs no capabilities.
"""
from __future__ import annotations

import subprocess
import xml.etree.ElementTree as ET

SCAN_TIMEOUT = 60 * 60
VERSION_TIMEOUT = 5 * 60


class NmapError(RuntimeError):
    pass


def scan_command(targets, excludes=(), top_ports: int = 100) -> list:
    command = ['nmap', '-sT', '-Pn', '-n', '-T4', '--open', '--max-retries', '1', '--host-timeout', '90s',
               '--top-ports', str(int(top_ports)), '-oX', '-']
    if excludes:
        command += ['--exclude', ','.join(excludes)]
    return command + ['--', *targets]


def version_command(host: str, ports) -> list:
    port_list = ','.join(str(int(p)) for p in sorted(ports))
    return ['nmap', '-sT', '-Pn', '-n', '-sV', '--version-light', '-p', port_list, '-oX', '-', '--', host]


def run(command, timeout: int = SCAN_TIMEOUT) -> str:
    try:
        done = subprocess.run(command, capture_output=True, text=True, timeout=timeout, check=False)
    except FileNotFoundError:
        raise NmapError('nmap is not installed in this container.') from None
    except subprocess.TimeoutExpired:
        raise NmapError(f'nmap did not finish within {timeout // 60} minutes.') from None
    if done.returncode != 0:
        message = (done.stderr or done.stdout or '').strip().splitlines()
        raise NmapError(f'nmap failed: {message[-1] if message else "exit code " + str(done.returncode)}')
    return done.stdout


def parse(xml_text: str) -> dict:
    """{ip: {(port, proto): {service, product, version}}} for every host with at least one open port."""
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError as error:
        raise NmapError(f"couldn't read nmap's output ({error}).") from None
    hosts = {}
    for host in root.iter('host'):
        address = next((a.get('addr') for a in host.findall('address') if a.get('addrtype') == 'ipv4'), None)
        if not address:
            continue
        ports = {}
        for port in host.iter('port'):
            state = port.find('state')
            if state is None or state.get('state') != 'open':
                continue
            service = port.find('service')
            info = {'service': '', 'product': '', 'version': ''}
            if service is not None:
                info = {'service': service.get('name', ''), 'product': service.get('product', ''),
                        'version': ' '.join(v for v in (service.get('version', ''), service.get('extrainfo', '')) if v)}
            ports[(int(port.get('portid')), port.get('protocol', 'tcp'))] = info
        if ports:
            hosts[address] = ports
    return hosts
