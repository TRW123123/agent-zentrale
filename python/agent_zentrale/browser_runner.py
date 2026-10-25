"""Allowlisted browser evidence runner; Playwright is optional."""
import hashlib
import json
import os
from pathlib import Path
from urllib.parse import urlsplit
from .errors import redact

FIELDS = {'goto': ('url',), 'click': ('selector',), 'fill': ('selector', 'value'),
          'wait_for': ('selector',), 'screenshot': (), 'expect_text': ('text',), 'pdf': ()}

def validate_url(url, hosts):
    p = urlsplit(url)
    if p.scheme not in ('http', 'https') or not p.hostname or p.username or p.password:
        raise ValueError('only HTTP(S) URLs without credentials allowed')
    if hosts and p.hostname.lower() not in hosts: raise ValueError('host not allowed')

def validate_spec(spec, hosts=None):
    hosts = hosts if hosts is not None else {h.strip().lower() for h in os.getenv('BROWSER_ALLOWED_HOSTS', '').split(',') if h.strip()}
    if not isinstance(spec, dict) or set(spec) != {'steps'} or not isinstance(spec['steps'], list) or not spec['steps']:
        raise ValueError('nonempty steps required')
    for step in spec['steps']:
        if not isinstance(step, dict) or not isinstance(step.get('action'), str) or step['action'] not in FIELDS: raise ValueError('action not allowed')
        fields = FIELDS[step['action']]
        if set(step) != {'action', *fields}: raise ValueError('unexpected or missing step fields')
        if any(not isinstance(step[f], str) or not step[f] for f in fields): raise ValueError('nonempty string required')
        if step['action'] == 'goto': validate_url(step['url'], hosts)
    return spec

def run(spec, output, hosts=None):
    hosts = hosts if hosts is not None else {h.strip().lower() for h in os.getenv('BROWSER_ALLOWED_HOSTS', '').split(',') if h.strip()}
    validate_spec(spec, hosts)
    from playwright.sync_api import sync_playwright
    output = Path(output)
    output.mkdir(parents=True, exist_ok=True, mode=0o700)
    report = {'verdict': 'pass', 'steps': [], 'errors': [], 'artifacts': []}
    with sync_playwright() as pw:
        browser = pw.chromium.launch()
        try:
            context = browser.new_context(service_workers='block', accept_downloads=False)
            def route_request(route):
                try: validate_url(route.request.url, hosts)
                except ValueError:
                    report['errors'].append('blocked request')
                    route.abort()
                else: route.continue_()
            context.route('**/*', route_request)
            page = context.new_page()
            page.set_default_timeout(15000)
            page.on('console', lambda msg: report['errors'].append('console error') if msg.type == 'error' else None)
            page.on('pageerror', lambda exc: report['errors'].append('page error'))
            for i, step in enumerate(spec['steps']):
                action = step['action']
                row = {'index': i, 'action': action, 'ok': True}
                try:
                    if action == 'goto': page.goto(step['url'])
                    elif action == 'click': page.locator(step['selector']).click()
                    elif action == 'fill': page.locator(step['selector']).fill(step['value'])
                    elif action == 'wait_for': page.locator(step['selector']).wait_for()
                    elif action == 'expect_text': page.get_by_text(step['text']).first.wait_for()
                    else:
                        name = f'artifact-{i}.' + ('png' if action == 'screenshot' else 'pdf')
                        path = output / name
                        if action == 'screenshot': page.screenshot(path=str(path), full_page=True)
                        else: page.pdf(path=str(path))
                        data = path.read_bytes()
                        report['artifacts'].append({'name': name, 'size': len(data), 'sha256': hashlib.sha256(data).hexdigest()})
                except Exception:
                    row.update(ok=False, error='browser step failed')
                report['steps'].append(row)
                if not row['ok']: break
        finally: browser.close()
    if report['errors'] or any(not s['ok'] for s in report['steps']): report['verdict'] = 'fail'
    (output / 'report.json').write_text(json.dumps(report, indent=2))
    return report
