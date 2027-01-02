import importlib.util
import json
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import Mock
from xml.sax.saxutils import escape


ROOT = Path(__file__).resolve().parents[1]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, ROOT / path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


importer = load('apply_monitors', 'scripts/apply-monitors.py')
windows_update = load('project_state', 'modules/windows-update/project_state.py')


class MonitorImportTest(unittest.TestCase):
    template = importer.MONITORS / 'high-findings.json'

    def test_create_then_keep(self):
        api = Mock(side_effect=[{'hits': {'hits': []}}, {'_id': 'new'}])
        plan = importer.plan_changes(api, [self.template], 'test', None, False)
        operation, _, created = plan[0]
        self.assertEqual(operation, 'create')
        self.assertFalse(created['enabled'])
        self.assertEqual(created['triggers'][0]['query_level_trigger']['actions'], [])
        importer.apply_changes(api, plan)
        self.assertEqual(api.call_args.args, ('POST', importer.ENDPOINT, created))

        created['enabled'] = True
        trigger = created['triggers'][0]['query_level_trigger']
        trigger['id'] = 'existing-trigger'
        api = Mock(side_effect=[{'hits': {'hits': [{'_id': 'new'}]}}, {'monitor': created}])
        operation, _, desired = importer.plan_changes(api, [self.template], 'test', None, False)[0]
        self.assertEqual(operation, 'keep')
        self.assertTrue(desired['enabled'])

    def test_update_retains_trigger_and_action_ids(self):
        previous = importer.render(self.template, 'test', 'old')
        trigger = previous['triggers'][0]['query_level_trigger']
        trigger['id'] = 'saved-trigger'
        trigger['actions'][0]['id'] = 'saved-action'
        api = Mock(side_effect=[{'hits': {'hits': [{'_id': 'found'}]}}, {'monitor': previous}])
        operation, monitor_id, desired = importer.plan_changes(api, [self.template], 'test', 'new', False)[0]
        self.assertEqual((operation, monitor_id), ('update', 'found'))
        trigger = desired['triggers'][0]['query_level_trigger']
        self.assertEqual(trigger['id'], 'saved-trigger')
        self.assertEqual(trigger['actions'][0]['id'], 'saved-action')
        self.assertEqual(trigger['actions'][0]['destination_id'], 'new')

    def test_server_query_serialization(self):
        actual = {
            'term': {'level': {'value': 'high', 'boost': 1.0}},
            'range': {'date': {'from': 'now-5m', 'to': 'now', 'include_lower': True, 'include_upper': True}},
            'aggregations': {'check': {'script': {'source': 'return true;', 'lang': 'painless'}}},
        }
        desired = {
            'term': {'level': 'high'}, 'range': {'date': {'gte': 'now-5m', 'lte': 'now'}},
            'aggs': {'check': {'script': 'return true;'}},
        }
        self.assertTrue(importer.contains_definition(actual, desired))
        self.assertFalse(importer.contains_definition(actual, {'range': {'date': {'gt': 'now-5m'}}}))

    def test_duplicates_refuse_to_plan(self):
        api = Mock(return_value={'hits': {'hits': [{'_id': 'a'}, {'_id': 'b'}]}})
        with self.assertRaisesRegex(RuntimeError, 'duplicates'):
            importer.plan_changes(api, [self.template], 'test', None, False)
        api.assert_called_once()


class WindowsUpdateTest(unittest.TestCase):
    now = datetime(2026, 12, 31, 12, tzinfo=timezone.utc)

    def report(self, age, **fields):
        payload = {'schema': 1, 'checked_at': (self.now - timedelta(hours=age)).isoformat(),
                   'result': 'ok', 'pending_count': 0, 'restart_required': False,
                   'listed_updates': [], 'details_truncated': False, **fields}
        return ('<Event><System><Channel>MSP-WindowsUpdate</Channel>'
                '<Provider Name="MSP-WindowsUpdate"/></System><EventData><Data>'
                f'{escape(json.dumps(payload))}</Data></EventData></Event>')

    def test_fresh_scan_reports_scan_and_projection_times(self):
        row = windows_update.make_record({'id': '001'}, self.report(5), self.now)
        self.assertEqual(row['update_status'], 'Brak oczekujących')
        self.assertEqual(row['last_scan'], (self.now - timedelta(hours=5)).isoformat())
        self.assertEqual(row['projected_at'], self.now.isoformat())

    def test_stale_failed_and_missing_reports(self):
        for report in (self.report(37), self.report(1, result='error', error_code='test'), None):
            with self.subTest(report=report):
                row = windows_update.make_record({'id': '001'}, report, self.now)
                self.assertEqual(row['update_status'], 'Brak aktualnych danych')
                self.assertNotIn('pending_count', row)
                self.assertEqual(row['projected_at'], self.now.isoformat())


if __name__ == '__main__':
    unittest.main()
