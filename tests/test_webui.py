import json
import urllib.error
import urllib.request
import unittest

from openac_research.webui import Telemetry, serve_dashboard


class TelemetryTests(unittest.TestCase):
    def test_snapshot_starts_empty_and_not_online(self):
        state = Telemetry().snapshot()
        self.assertFalse(state['device']['online'])
        self.assertEqual(state['radios'], [])
        self.assertEqual(state['stations'], [])
        self.assertFalse(state['demo'])

    def test_demo_fill_is_labelled_and_complete(self):
        telemetry = Telemetry()
        telemetry.fill_demo()
        state = telemetry.snapshot()
        self.assertTrue(state['demo'])
        self.assertTrue(state['device']['online'])
        self.assertEqual([radio['band'] for radio in state['radios']], ['2.4G', '5G'])
        for radio in state['radios']:
            self.assertEqual(len(radio['history']['utilization']), 40)
            self.assertEqual(len(radio['history']['noise']), 40)
        self.assertEqual(len(state['stations']), 6)
        self.assertIn('no AP is connected', state['events'][0]['text'])

    def test_history_is_bounded(self):
        telemetry = Telemetry()
        radio = telemetry.set_radio(1, '2.4G')
        for value in range(200):
            telemetry.push_history(radio, 'utilization', value)
        self.assertEqual(len(radio['history']['utilization']), 40)

    def test_events_are_bounded_newest_first(self):
        telemetry = Telemetry()
        for index in range(60):
            telemetry.event('event %d' % index)
        self.assertEqual(len(telemetry.events), 40)
        self.assertEqual(telemetry.events[0]['text'], 'event 59')


class DashboardServerTests(unittest.TestCase):
    def setUp(self):
        self.telemetry = Telemetry()
        self.telemetry.fill_demo()
        self.server, _ = serve_dashboard(self.telemetry, port=0)
        self.base = 'http://127.0.0.1:%d' % self.server.server_address[1]

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()

    def test_state_endpoint_returns_json(self):
        with urllib.request.urlopen(self.base + '/api/state', timeout=10) as response:
            self.assertEqual(response.status, 200)
            self.assertEqual(response.headers['Content-Type'], 'application/json')
            state = json.load(response)
        self.assertEqual(state['device']['name'], 'OpenAC (demo)')
        self.assertEqual(len(state['radios']), 2)

    def test_page_renders_the_dashboard(self):
        with urllib.request.urlopen(self.base + '/', timeout=10) as response:
            body = response.read().decode('utf-8')
        for marker in ('OpenAC', 'api/state', 'chart-util', 'demo data, no AP'):
            self.assertIn(marker, body)

    def test_unknown_path_is_404(self):
        with self.assertRaises(urllib.error.HTTPError) as caught:
            urllib.request.urlopen(self.base + '/missing', timeout=10)
        self.assertEqual(caught.exception.code, 404)


if __name__ == '__main__':
    unittest.main()
