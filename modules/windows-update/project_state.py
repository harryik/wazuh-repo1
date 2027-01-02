#!/usr/bin/env python3
"""Project the latest Windows Update report into one inventory record per endpoint."""
import base64
import json
import os
import ssl
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path
from xml.etree import ElementTree

INVENTORY = 'wazuh-states-inventory-system'
EVENTS = 'wazuh-events-v5-system-activity'
STATE_INDEX = 'msp-windows-update-state'
FRESHNESS = timedelta(hours=36)
EVENT_DATASET = 'msp-windowsupdate'
EVENT_CODE = '20900'
CHANNEL = 'MSP-WindowsUpdate'


def utcnow():
    return datetime.now(timezone.utc)


def inventory_hosts(api, group):
    after = None
    while True:
        pages = {'size': 100, 'sources': [{'agent': {'terms': {'field': 'wazuh.agent.id'}}}]}
        if after is not None:
            pages['after'] = after
        response = api(f'/{INVENTORY}/_search', 'POST', {
            'size': 0,
            'query': {'bool': {'filter': [
                {'term': {'wazuh.agent.groups': group}},
                {'term': {'wazuh.agent.host.os.type': 'windows'}},
            ]}},
            'aggs': {'hosts': {'composite': pages, 'aggs': {'inventory': {'top_hits': {
                'size': 1, '_source': ['wazuh.agent.id', 'wazuh.agent.name', 'wazuh.agent.groups'],
            }}}}},
        })['aggregations']['hosts']
        for host in response['buckets']:
            yield host['inventory']['hits']['hits'][0]['_source']['wazuh']['agent']
        after = response.get('after_key')
        if not after or not response['buckets']:
            break


def latest_event(api, agent_id, group):
    response = api(f'/{EVENTS}/_search', 'POST', {
        'size': 1,
        'sort': [{'@timestamp': 'desc'}],
        '_source': ['event.original'],
        'query': {'bool': {'filter': [
            {'term': {'wazuh.agent.id': agent_id}},
            {'term': {'wazuh.agent.groups': group}},
            {'term': {'event.dataset': EVENT_DATASET}},
            {'term': {'event.code': EVENT_CODE}},
            {'range': {'@timestamp': {'gte': 'now-7d'}}},
        ]}},
    })
    hits = response['hits']['hits']
    return hits[0]['_source']['event']['original'] if hits else None


def read_report(raw):
    root = ElementTree.fromstring(raw)
    metadata = root.find('./{*}System')
    if metadata is None or metadata.findtext('{*}Channel') != CHANNEL:
        raise ValueError('Unexpected Windows event channel')
    provider = metadata.find('{*}Provider')
    if provider is None or provider.get('Name') != CHANNEL:
        raise ValueError('Unexpected Windows event provider')
    payload = root.findtext('./{*}EventData/{*}Data')
    parsed = json.loads(payload)
    if parsed.get('schema') != 1 or parsed.get('result') not in ('ok', 'error'):
        raise ValueError('Unsupported Windows Update report')
    return parsed


def make_record(agent, raw, now):
    state = {
        'wazuh': {'agent': agent},
        'projected_at': now.isoformat(),
        'update_status': 'Brak aktualnych danych',
        'scan_detail': 'Brak raportu Windows Update',
        'restart_status': 'Brak danych',
    }
    if not raw:
        return state
    try:
        report = read_report(raw)
        checked_at = datetime.fromisoformat(report['checked_at'].replace('Z', '+00:00'))
        if checked_at.tzinfo is None or checked_at - now > timedelta(minutes=5):
            raise ValueError('Invalid scan timestamp')
        state['last_scan'] = checked_at.isoformat()
        if now - checked_at > FRESHNESS:
            state['scan_detail'] = 'Skan starszy niż 36 godzin'
            return state
        if report['result'] != 'ok':
            code = report.get('error_code')
            state['scan_detail'] = f'Błąd skanu ({code})' if isinstance(code, str) else 'Błąd skanu'
            return state
        pending = report['pending_count']
        restart = report['restart_required']
        items = report['listed_updates']
        if type(pending) is not int or pending < 0 or type(restart) is not bool:
            raise ValueError('Invalid update count or reboot status')
        if not isinstance(items, list) or len(items) > min(20, pending):
            raise ValueError('Invalid update list')
        summaries = []
        kb_ids = []
        for item in items:
            kb_ids.extend(item['kb'])
            label = ', '.join(item['kb'])
            summaries.append(f"{label} · {item['title']}" if label else item['title'])
        state.update(
            pending_count=pending,
            restart_status='Wymagany' if restart else 'Niewymagany',
            update_status='Oczekują aktualizacje' if pending else 'Brak oczekujących',
            scan_detail=(f'Lista skrócona do {len(items)} z {pending}' if report['details_truncated'] else 'Skan zakończony'),
            kb_ids=sorted(set(kb_ids)),
            update_titles=summaries,
        )
    except (ValueError, KeyError, TypeError, AttributeError, ElementTree.ParseError):
        state['scan_detail'] = 'Nieprawidłowy raport Windows Update'
    return state


def indexer_api():
    credential_dir = Path(os.environ['CREDENTIALS_DIRECTORY'])
    credentials = json.loads((credential_dir / 'indexer.json').read_text())
    basic = base64.b64encode(f"{credentials['user']}:{credentials['password']}".encode()).decode()
    tls = ssl.create_default_context(cafile='/etc/wazuh-windows-update/indexer-ca.pem')
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=tls),
    )

    def request(path, method='GET', payload=None):
        data = json.dumps(payload).encode() if payload is not None else None
        req = urllib.request.Request(
            'https://127.0.0.1:9200' + path, data=data, method=method,
            headers={'Authorization': f'Basic {basic}', 'Content-Type': 'application/json'},
        )
        with opener.open(req, timeout=15) as response:
            result = json.load(response)
        if result.get('timed_out') or result.get('_shards', {}).get('failed', 0):
            raise RuntimeError(f'Incomplete Indexer response for {path}')
        return result

    return request


def main():
    group = os.environ.get('WAZUH_UPDATE_GROUP', '')
    if not group.startswith('client-') or len(group) <= len('client-'):
        raise RuntimeError('Set WAZUH_UPDATE_GROUP to the client group, for example client-example-client')
    api = indexer_api()
    now = utcnow()
    count = 0
    for agent in inventory_hosts(api, group):
        agent_id = urllib.parse.quote(agent['id'], safe='')
        state = make_record(agent, latest_event(api, agent['id'], group), now)
        api(f'/{STATE_INDEX}/_doc/{agent_id}', 'PUT', state)
        count += 1
    print(f'Windows Update inventory: {count} endpoint(s) updated')


if __name__ == '__main__':
    main()
