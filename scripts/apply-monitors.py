#!/usr/bin/env python3
"""Plan or apply Wazuh monitor templates for one client over HTTPS."""

import argparse
import base64
import getpass
import json
import re
import ssl
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlsplit
from urllib.request import HTTPRedirectHandler, HTTPSHandler, Request, build_opener


MONITORS = Path(__file__).resolve().parents[1] / 'base/alerting'
ENDPOINT = '/_plugins/_alerting/monitors'
CLIENT_ID = re.compile(r'[a-z0-9][a-z0-9-]{0,47}')


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def make_api(url, ca, username, password):
    token = base64.b64encode(f'{username}:{password}'.encode()).decode()
    opener = build_opener(NoRedirect(), HTTPSHandler(context=ssl.create_default_context(cafile=ca)))

    def api(method, path, body=None):
        data = None if body is None else json.dumps(body).encode()
        request = Request(url + path, data=data, method=method, headers={
            'Authorization': f'Basic {token}', 'Content-Type': 'application/json',
        })
        try:
            with opener.open(request, timeout=30) as response:
                return json.load(response)
        except HTTPError as error:
            raise RuntimeError(f'{method} {path}: HTTP {error.code}') from error

    return api


def render(template, client_id, channel):
    monitor = json.loads(template.read_text(encoding='utf-8').replace('{{CLIENT_ID}}', client_id))
    for trigger in monitor['triggers']:
        for spec in trigger.values():
            if channel is None:
                spec['actions'] = []
                continue
            for action in spec['actions']:
                action['destination_id'] = channel
    return monitor


def contains_definition(actual, desired):
    # The Alerting API adds server-generated fields such as trigger and action IDs.
    if isinstance(desired, dict):
        if not isinstance(actual, dict):
            return False
        if 'include_lower' in actual and 'include_upper' in actual:
            actual = {
                **actual,
                'gte' if actual['include_lower'] else 'gt': actual.get('from'),
                'lte' if actual['include_upper'] else 'lt': actual.get('to'),
            }
        return all(contains_definition(
            actual.get(key, actual.get('aggregations') if key == 'aggs' else None), value
        ) for key, value in desired.items())
    if isinstance(desired, list):
        return isinstance(actual, list) and len(actual) == len(desired) and all(
            contains_definition(current, expected) for current, expected in zip(actual, desired))
    if isinstance(actual, dict) and isinstance(desired, str):
        if set(actual) == {'value', 'boost'} and actual['boost'] == 1.0:
            return actual['value'] == desired
        if set(actual) == {'source', 'lang'} and actual['lang'] == 'painless':
            return actual['source'] == desired
    return actual == desired


def preserve_trigger_ids(existing, desired):
    for trigger in desired['triggers']:
        for kind, spec in trigger.items():
            saved = next((entry[kind] for entry in existing['triggers']
                          if kind in entry and entry[kind]['name'] == spec['name']), None)
            if saved is None:
                continue
            if 'id' in saved:
                spec['id'] = saved['id']
            action_ids = {action['name']: action['id'] for action in saved['actions'] if 'id' in action}
            for action in spec['actions']:
                if action['name'] in action_ids:
                    action['id'] = action_ids[action['name']]


def plan_changes(api, templates, client, channel, enable):
    plan = []
    for template in templates:
        desired = render(template, client, channel)
        name = desired['name']
        result = api('POST', ENDPOINT + '/_search', {
            'size': 2, 'query': {'term': {'monitor.name.keyword': name}},
        })
        hits = result['hits']['hits']
        if len(hits) > 1:
            raise RuntimeError(f'More than one monitor named {name!r}. Resolve the duplicates before applying.')
        if not hits:
            desired['enabled'] = enable
            plan.append(('create', None, desired))
            continue
        hit = hits[0]
        existing = api('GET', f'{ENDPOINT}/{quote(hit["_id"], safe="")}')['monitor']
        if existing['name'] != name:
            raise RuntimeError(f'Monitor name changed while planning: {name!r}. Run the plan again.')
        desired['enabled'] = enable or existing['enabled']
        preserve_trigger_ids(existing, desired)
        operation = 'keep' if contains_definition(existing, desired) else 'update'
        plan.append((operation, hit['_id'], desired))
    return plan


def apply_changes(api, plan):
    for operation, monitor_id, desired in plan:
        if operation == 'create':
            response = api('POST', ENDPOINT, desired)
            print(f'created {response["_id"]}  {desired["name"]}')
        elif operation == 'update':
            response = api('PUT', f'{ENDPOINT}/{quote(monitor_id, safe="")}', desired)
            print(f'updated {response["_id"]}  {desired["name"]}')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--indexer', required=True, help='HTTPS URL of the Indexer')
    parser.add_argument('--ca', required=True, help='Trusted Indexer CA PEM')
    parser.add_argument('--user', required=True)
    parser.add_argument('--client', required=True, help='Client ID without the client- prefix')
    parser.add_argument('--channel', help='Opt in to notification actions with this channel ID')
    parser.add_argument('--template-dir', type=Path, default=MONITORS,
                        help='Directory of monitor JSON templates, including any adapted stream lists')
    parser.add_argument('--apply', action='store_true', help='Apply the plan')
    parser.add_argument('--enable', action='store_true', help='Enable the selected monitors')
    args = parser.parse_args()
    if not CLIENT_ID.fullmatch(args.client):
        parser.error('Invalid client ID.')
    address = urlsplit(args.indexer)
    if (address.scheme != 'https' or not address.hostname or address.username is not None
            or address.path not in ('', '/') or address.query or address.fragment):
        parser.error('Supply an HTTPS Indexer origin without credentials or a path.')
    if args.enable and not args.apply:
        parser.error('--enable requires --apply.')
    templates = sorted(args.template_dir.glob('*.json'))
    if not templates:
        parser.error('No monitor templates found.')
    try:
        api = make_api(args.indexer.rstrip('/'), args.ca, args.user, getpass.getpass('Indexer password: '))
        plan = plan_changes(api, templates, args.client, args.channel, args.enable)
        for action, monitor_id, desired in plan:
            state = 'enabled' if desired['enabled'] else 'disabled'
            print(f'{action:6}  {state:8}  {monitor_id or "-"}  {desired["name"]}')
        if args.apply:
            apply_changes(api, plan)
    except (OSError, URLError, RuntimeError, ValueError) as error:
        parser.exit(1, f'{error}\n')


if __name__ == '__main__':
    main()
