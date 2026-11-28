"""Allowlisted browser evidence runner. An empty allowlist fails closed."""
import hashlib
import ipaddress
import json
import os
import re
import secrets
import socket
from pathlib import Path
from urllib.parse import urlsplit
from .errors import BlockedError
from .lease import assert_private_dir
from .worker import spec_hash

FIELDS = {'goto': ('url',), 'click': ('selector',), 'fill': ('selector', 'value'),
          'wait_for': ('selector',), 'screenshot': (), 'expect_text': ('text',), 'pdf': ()}

def _host_key(hostname):
    if any(char in hostname for char in '%\\ \t\r\n'):
        raise ValueError('invalid host')
    try:
        return hostname.encode('idna').decode('ascii')
    except UnicodeError as exc:
        raise ValueError('invalid host') from exc

def normalize_hosts(hosts):
    items = os.getenv('BROWSER_ALLOWED_HOSTS', '').split(',') if hosts is None else hosts
    cleaned = set()
    for item in items:
        text = str(item).strip().lower().rstrip('.')
        if text:
            cleaned.add(_host_key(text))
    if not cleaned:
        raise ValueError('host allowlist required')
    return cleaned

def _blocked_ip(value):
    ip = ipaddress.ip_address(str(value).split('%', 1)[0])
    mapped = getattr(ip, 'ipv4_mapped', None)
    if mapped is not None:
        ip = mapped
    return not ip.is_global

def _addresses(hostname):
    try:
        ipaddress.ip_address(hostname)
        return [hostname]
    except ValueError:
        pass
    if re.fullmatch(r'\d+', hostname) or re.fullmatch(r'0x[0-9a-f]+', hostname, re.IGNORECASE):
        raise ValueError('numeric host rejected')
    try:
        infos = socket.getaddrinfo(hostname, 443, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise ValueError('host did not resolve') from exc
    ips = [item[4][0] for item in infos]
    if not ips:
        raise ValueError('host did not resolve')
    return ips

def validate_url(url, hosts, cache=None):
    if not isinstance(url, str) or any(char in url for char in ' \t\r\n\\'):
        raise ValueError('invalid URL')
    parsed = urlsplit(url)
    if parsed.scheme != 'https' or not parsed.hostname or parsed.username or parsed.password or parsed.port not in (None, 443):
        raise ValueError('only HTTPS on port 443 without credentials allowed')
    allowed = normalize_hosts(hosts)
    host = _host_key(parsed.hostname.lower().rstrip('.'))
    if host not in allowed:
        raise ValueError('host not allowed')
    ips = cache.get(host) if cache is not None and host in cache else _addresses(host)
    if cache is not None:
        cache[host] = ips
    if any(_blocked_ip(ip) for ip in ips):
        raise ValueError('address not allowed')

def validate_spec(spec, hosts=None):
    allowed = normalize_hosts(hosts)
    if not isinstance(spec, dict) or set(spec) != {'steps'} or not isinstance(spec['steps'], list) or not spec['steps']:
        raise ValueError('nonempty steps required')
    for step in spec['steps']:
        if not isinstance(step, dict) or not isinstance(step.get('action'), str) or step['action'] not in FIELDS:
            raise ValueError('action not allowed')
        fields = FIELDS[step['action']]
        if set(step) != {'action', *fields}:
            raise ValueError('unexpected or missing step fields')
        if any(not isinstance(step[field], str) or not step[field] for field in fields):
            raise ValueError('nonempty string required')
        if step['action'] == 'goto':
            validate_url(step['url'], allowed)
    return spec

def run(spec, output, hosts=None, approved_spec_hash=None):
    allowed = normalize_hosts(hosts)
    validate_spec(spec, allowed)
    digest = spec_hash(spec)
    if not isinstance(approved_spec_hash, str) or len(approved_spec_hash) != len(digest) or not secrets.compare_digest(approved_spec_hash, digest):
        raise BlockedError('human approval required for exact spec')
    from playwright.sync_api import sync_playwright
    output = assert_private_dir(output)
    report = {'verdict': 'pass', 'steps': [], 'errors': [], 'artifacts': []}
    cache = {}
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch()
        try:
            context = browser.new_context(service_workers='block', accept_downloads=False)
            def route_request(route):
                try:
                    validate_url(route.request.url, allowed, cache)
                except ValueError:
                    report['errors'].append('blocked request')
                    route.abort()
                else:
                    route.continue_()
            context.route('**/*', route_request)
            page = context.new_page()
            page.set_default_timeout(15000)
            page.on('console', lambda msg: report['errors'].append('console error') if msg.type == 'error' else None)
            page.on('pageerror', lambda exc: report['errors'].append('page error'))
            for index, step in enumerate(spec['steps']):
                action = step['action']
                row = {'index': index, 'action': action, 'ok': True}
                try:
                    if action == 'goto': page.goto(step['url'])
                    elif action == 'click': page.locator(step['selector']).click()
                    elif action == 'fill': page.locator(step['selector']).fill(step['value'])
                    elif action == 'wait_for': page.locator(step['selector']).wait_for()
                    elif action == 'expect_text': page.get_by_text(step['text']).first.wait_for()
                    else:
                        name = f'artifact-{index}.' + ('png' if action == 'screenshot' else 'pdf')
                        path = output / name
                        if action == 'screenshot': page.screenshot(path=str(path), full_page=True)
                        else: page.pdf(path=str(path))
                        data = path.read_bytes()
                        report['artifacts'].append({'name': name, 'size': len(data), 'sha256': hashlib.sha256(data).hexdigest()})
                except Exception:
                    row.update(ok=False, error='browser step failed')
                report['steps'].append(row)
                if not row['ok']:
                    break
        finally:
            browser.close()
    if report['errors'] or any(not step['ok'] for step in report['steps']):
        report['verdict'] = 'fail'
    (output / 'report.json').write_text(json.dumps(report, indent=2))
    return report
