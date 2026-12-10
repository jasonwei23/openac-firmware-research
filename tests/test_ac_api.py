"""The AC's JSON API, pinned to the request shapes the device itself sends."""
import json
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from openac_research import ac_api
from openac_research.ac_api import AcApi, AcApiError

# Recorded from the AC's own page when it created "WireProbe"; the shape is the
# whole point of the module, so it is pinned verbatim.
RECORDED_ADD = json.loads(
    '{"method":"add","apmng_wserv":{"table":"wlan_serv","para":{'
    '"serv_id":"","enable":"on","ssid":"WireProbe","ssid_code_type":"1",'
    '"desc":"","isolate":"0","ssidbrd":"1","encryption":"0",'
    '"bw_ctrl_enable":"0","bw_ctrl_mode":"1","up_limit":"128",'
    '"down_limit":"128","auto_bind":"on","default_bind_freq":"771",'
    '"default_bind_vlan":"0","mlo_switch":"0","bind_vlan_type":"single_vlan"}}}')


class Transport:
    """Records what was posted and replays canned answers."""

    def __init__(self, answers):
        self.answers = list(answers)
        self.posted = []

    def __call__(self, path, payload):
        self.posted.append((path, payload))
        if not self.answers:
            raise AssertionError('unexpected call to %s' % path)
        return json.dumps(self.answers.pop(0))


def logged_in(answers):
    return [{'nonce': 'AbC123', 'encrypt_type': ['3'], 'error_code': 0},
            {'stok': 'deadbeef', 'role': 'sys_admin', 'error_code': 0}] + answers


class PayloadTests(unittest.TestCase):
    def test_open_service_matches_the_recorded_request(self):
        para = ac_api.wlan_service_payload('WireProbe')
        self.assertEqual(para, RECORDED_ADD['apmng_wserv']['para'])

    def test_security_fields_only_appear_when_the_network_is_not_open(self):
        open_para = ac_api.wlan_service_payload('lab')
        for name in ac_api.SECURITY_FIELDS:
            self.assertNotIn(name, open_para)
        wpa = ac_api.wlan_service_payload(
            'lab', encryption=ac_api.ENCRYPTION_WPA_WPA2_PSK, key='962978926')
        self.assertEqual(wpa['encryption'], '1')
        self.assertEqual(wpa['key'], '962978926')
        self.assertEqual(wpa['auth'], '3')
        self.assertEqual(wpa['cipher'], '2')
        self.assertEqual(wpa['key_update_intv'], '86400')

    def test_encryption_enum_and_psk_bounds_are_enforced(self):
        with self.assertRaises(ValueError):
            ac_api.wlan_service_payload('lab', encryption=2)
        with self.assertRaises(ValueError):
            ac_api.wlan_service_payload('lab', encryption=5)
        with self.assertRaises(ValueError):
            ac_api.wlan_service_payload(
                'lab', encryption=ac_api.ENCRYPTION_WPA_WPA2_PSK, key='short')
        with self.assertRaises(ValueError):
            ac_api.wlan_service_payload('')
        with self.assertRaises(ValueError):
            ac_api.wlan_service_payload('x' * 33)

    def test_broadcast_flag_and_all_radio_mask_are_defaults(self):
        para = ac_api.wlan_service_payload('lab')
        self.assertEqual(para['ssidbrd'], str(ac_api.SSID_BROADCAST))
        self.assertEqual(para['default_bind_freq'], str(ac_api.BIND_ALL_RADIOS))
        hidden = ac_api.wlan_service_payload('lab', broadcast=0)
        self.assertEqual(hidden['ssidbrd'], '0')


class SessionTests(unittest.TestCase):
    def test_login_hashes_password_with_the_nonce_and_reuses_stok(self):
        transport = Transport(logged_in([{'apmng_wserv': {'wlan_serv': []},
                                         'error_code': 0}]))
        api = AcApi(transport=transport, password='secret')
        self.assertEqual(api.login(), 'deadbeef')
        path, payload = transport.posted[0]
        self.assertEqual(path, '/')
        self.assertEqual(payload['user_management'], {'get_encrypt_info': None})
        path, payload = transport.posted[1]
        import hashlib
        self.assertEqual(payload['login']['password'],
                         hashlib.md5(b'secret:AbC123').hexdigest())
        self.assertEqual(payload['login']['encrypt_type'], '3')
        api.wlan_services()
        self.assertEqual(transport.posted[2][0], '/stok=deadbeef/ds')

    def test_error_code_raises_with_the_code_attached(self):
        transport = Transport(logged_in([{'error_code': -40209}]))
        api = AcApi(transport=transport, password='secret')
        with self.assertRaises(AcApiError) as caught:
            api.wlan_services()
        self.assertEqual(caught.exception.error_code, -40209)

    def test_login_without_nonce_or_stok_is_an_error(self):
        api = AcApi(transport=Transport([{'error_code': 0}]), password='x')
        with self.assertRaises(AcApiError):
            api.login()
        api = AcApi(transport=Transport([{'nonce': 'n', 'error_code': 0},
                                         {'error_code': -40301}]), password='x')
        with self.assertRaises(AcApiError):
            api.login()


class ShapeTests(unittest.TestCase):
    def test_add_returns_the_allocated_serv_id(self):
        transport = Transport(logged_in([
            {'apmng_wserv': {'name': ['wlan_serv_4']}, 'error_code': 0}]))
        api = AcApi(transport=transport, password='secret')
        self.assertEqual(api.add_wlan_service('HttpProbe'), '4')
        path, payload = transport.posted[2]
        self.assertEqual(payload['method'], 'add')
        self.assertEqual(payload['apmng_wserv']['table'], 'wlan_serv')
        self.assertEqual(payload['apmng_wserv']['para']['serv_id'], '')

    def test_access_point_read_needs_an_empty_filter(self):
        transport = Transport(logged_in([{
            'apmng_status': {'ap_list': [
                {'ap_list_0': {'mac': '74-39-89-FF-B8-CA', 'ip': '192.168.99.225'}},
                {'ap_list_1': {'mac': '74-39-89-FF-C1-AC', 'ip': '192.168.99.186'}}]},
            'error_code': 0}]))
        api = AcApi(transport=transport, password='secret')
        found = api.access_points()
        self.assertEqual(sorted(found), ['74:39:89:ff:b8:ca', '74:39:89:ff:c1:ac'])
        self.assertEqual(found['74:39:89:ff:b8:ca']['ip'], '192.168.99.225')
        payload = transport.posted[2][1]
        self.assertEqual(payload['apmng_status']['filter'], [{}])

    def test_access_point_radios_get_numeric_counts_and_decoded_load(self):
        transport = Transport(logged_in([{
            'apmng_status': {'ap_list': [{'ap_list_0': {
                'mac': '74-39-89-FF-B8-CA', 'link_status': 'online',
                'rf_entry': [{'freq_name': '2.4GHz', 'channel': '6',
                              'rf_client_num': '6', 'channel_load': '23%25'},
                             {'freq_name': '5GHz', 'channel': '52',
                              'rf_client_num': '0', 'channel_load': '1%25'}]}}]},
            'error_code': 0}]))
        radio = AcApi(transport=transport, password='secret').access_points()[
            '74:39:89:ff:b8:ca']['rf_entry'][0]
        self.assertEqual((radio['rf_client_num'], radio['channel_load']), (6, '23%'))

    def test_client_read_flattens_the_radio_entries(self):
        # Recorded verbatim from the AC's own `client_list` answer.
        transport = Transport(logged_in([{'apmng_client': {
            'count': {'client_list': 2},
            'client_list': [
                {'client_list_600': {
                    'mac': '50-88-11-69-DC-2C', 'ip': '192.168.99.201',
                    'ssid': 'IOTWifi', 'entry_id': '600', 'vlan_id': '0',
                    'ap_name': 'TL-7AP5100HC-PoE%2fDC%e6%98%93%e5%b1%95%e7%89%88-0000',
                    'rf_entry': [{'freq_name': '2.4GHz', 'rssi': '-38',
                                  'nego_rate': '114'}]}},
                {'client_list_601': {
                    'mac': 'E2-F1-E1-0B-52-42', 'ip': '192.168.99.216',
                    'ssid': 'RoomWifi', 'entry_id': '601', 'vlan_id': '1',
                    'ap_name': 'TL-7AP5100HC',
                    'rf_entry': [{'freq_name': '5GHz', 'rssi': '-60',
                                  'nego_rate': '433'},
                                 {'freq_name': '2.4GHz', 'rssi': '-71',
                                  'nego_rate': '26'}]}}]},
            'error_code': 0}]))
        api = AcApi(transport=transport, password='secret')
        found = api.clients()
        self.assertEqual([client['mac'] for client in found],
                         ['50:88:11:69:dc:2c', 'e2:f1:e1:0b:52:42'])
        first, second = found
        self.assertEqual((first['ssid'], first['rssi'], first['nego_rate']),
                         ('IOTWifi', -38, 114))
        self.assertEqual(first['ap_name'], 'TL-7AP5100HC-PoE/DC易展版-0000')
        self.assertEqual([radio['freq_name'] for radio in second['radios']],
                         ['5GHz', '2.4GHz'])
        self.assertEqual(second['vlan_id'], 1)
        self.assertEqual(transport.posted[2][1]['apmng_client']['filter'], [{}])

    def test_roam_read_uses_a_name_not_a_table(self):
        transport = Transport(logged_in([{'apmng_roam': {'roam': {
            '11k_switch': 'on', '2g_rssi_trigger_threshold': '-75'}}}]))
        settings = AcApi(transport=transport, password='secret').roam_settings()
        self.assertEqual(settings['2g_rssi_trigger_threshold'], '-75')
        self.assertEqual(transport.posted[2][1],
                         {'method': 'get', 'apmng_roam': {'name': 'roam'}})

    def test_roam_write_matches_the_recorded_request(self):
        # Recorded from the AC's own page while saving the roaming settings.
        current = {key: 'off' for key in ac_api.ROAM_WRITABLE}
        current.update({'11k_switch': 'on', '11v_switch': 'on', '11r_switch': 'on',
                        'rssi_trigger_threshold_high_performance': '-65',
                        '2g_roaming_threshold_type': ['rssi'],
                        '2g_rssi_trigger_threshold': '-75',
                        '5g_roaming_threshold_type': ['rssi'],
                        '5g_rssi_trigger_threshold': '-80'})
        transport = Transport(logged_in([{'apmng_roam': {'roam': current}},
                                         {'error_code': 0}]))
        AcApi(transport=transport, password='secret').set_roam_settings(
            **{'11k_switch': 'on', '11v_switch': 'on', '11r_switch': 'on',
               'rssi_trigger_threshold_high_performance': '-66',
               '2g_roaming_threshold_type': ['rssi'],
               '2g_rssi_trigger_threshold': '-75', '2g_low_rssi_kick': 'off',
               '5g_roaming_threshold_type': ['rssi'],
               '5g_rssi_trigger_threshold': '-80', '5g_low_rssi_kick': 'off'})
        payload = transport.posted[3][1]
        self.assertEqual(payload['method'], 'set')
        self.assertEqual(payload['apmng_roam']['roam'][
            'rssi_trigger_threshold_high_performance'], '-66')
        self.assertEqual(sorted(payload['apmng_roam']['roam']),
                         sorted(ac_api.ROAM_WRITABLE))

    def test_roam_write_refuses_a_field_the_page_never_sends(self):
        with self.assertRaises(ValueError):
            AcApi(transport=Transport(logged_in([{}])),
                  password='secret').set_roam_settings(stats_interval='5')

    def test_balance_and_network_mode_read_the_objects_the_page_reads(self):
        transport = Transport(logged_in([
            {'apmng_balance': {'settings': {
                'usr_threshold': '20', 'rssi_threshold': '-75',
                'dif_threshold': '4', 'max_fail_num': '3',
                'mode': 'session', 'enable': 'off'}}},
            {'apmng_roam': {'wireless_network_mode': {
                'wireless_network_mode': '0', 'cur_wireless_network_mode': '1',
                'high_performance_roam_cnt': '1', 'default_roam_cnt': '2'}}}]))
        api = AcApi(transport=transport, password='secret')
        balance = api.balance_settings()
        self.assertEqual((balance['usr_threshold'], balance['mode']), ('20', 'session'))
        mode = api.wireless_network_mode()
        self.assertEqual((mode['wireless_network_mode'],
                          mode['cur_wireless_network_mode']), ('0', '1'))
        self.assertEqual(transport.posted[2][1],
                         {'method': 'get', 'apmng_balance': {'name': 'settings'}})
        self.assertEqual(transport.posted[3][1],
                         {'method': 'get', 'apmng_roam': {'name': 'wireless_network_mode'}})

    def test_delete_sends_one_filter_entry_per_id(self):
        transport = Transport(logged_in([{'error_code': 0}]))
        api = AcApi(transport=transport, password='secret')
        api.delete_wlan_services([3, '4'])
        payload = transport.posted[2][1]
        self.assertEqual(payload['method'], 'delete')
        self.assertEqual(payload['apmng_wserv']['filter'],
                         [{'serv_id': '3'}, {'serv_id': '4'}])

    def test_service_read_is_keyed_by_serv_id(self):
        transport = Transport(logged_in([{
            'apmng_wserv': {'wlan_serv': [
                {'wlan_serv_0': {'serv_id': '0', 'ssid': 'IOTWifi'}},
                {'wlan_serv_1': {'serv_id': '1', 'ssid': 'RoomWifi'}}]},
            'error_code': 0}]))
        api = AcApi(transport=transport, password='secret')
        services = api.wlan_services()
        self.assertEqual(sorted(services), ['0', '1'])
        self.assertEqual(services['1']['ssid'], 'RoomWifi')


if __name__ == '__main__':
    unittest.main()
