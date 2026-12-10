"""Read and change WLAN services on a real AC, for comparison and provisioning.

    python tools/ac_wlan.py --host 192.168.99.253 list
    python tools/ac_wlan.py --host 192.168.99.253 --password ... add "Lab" --open
    python tools/ac_wlan.py --host 192.168.99.253 --password ... add "Lab" --wpa2 secret123
    python tools/ac_wlan.py --host 192.168.99.253 --password ... delete 3 4
    python tools/ac_wlan.py --host 192.168.99.253 --password ... aps
    python tools/ac_wlan.py --host 192.168.99.253 --password ... clients
    python tools/ac_wlan.py --host 192.168.99.253 --password ... roam
    python tools/ac_wlan.py --host 192.168.99.253 --password ... roam --set 11k_switch=off
    python tools/ac_wlan.py --host 192.168.99.253 --password ... balance

The password is taken from --password, then $AC_PASSWORD, then a prompt, so it
never has to sit in a shell history.
"""
import argparse
import getpass
import os
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from openac_research import ac_api


def describe(fields):
    return '%-4s %-32s enc=%s brd=%s %s' % (
        fields.get('serv_id'), fields.get('ssid'), fields.get('encryption'),
        fields.get('ssidbrd'), 'on' if fields.get('enable') == 'on' else 'off')


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument('action', choices=('list', 'add', 'delete', 'aps', 'clients', 'roam', 'balance'))
    parser.add_argument('values', nargs='*', help='SSID for add, serv_ids for delete')
    parser.add_argument('--host', default=os.environ.get('AC_HOST', '192.168.99.253'))
    parser.add_argument('--user', default='admin')
    parser.add_argument('--password', default=os.environ.get('AC_PASSWORD'))
    parser.add_argument('--open', action='store_true', help='add an open network')
    parser.add_argument('--wpa2', metavar='PSK', help='add a WPA/WPA2-PSK network')
    parser.add_argument('--wpa3', metavar='PSK', help='add a WPA2/WPA3-SAE network')
    parser.add_argument('--set', action='append', default=[], metavar='FIELD=VALUE',
                        help='roam: write one setting, repeatable, e.g. 11k_switch=off')
    args = parser.parse_args(argv)

    password = args.password or getpass.getpass('AC password for %s: ' % args.user)
    api = ac_api.AcApi(args.host, username=args.user, password=password)
    api.login()

    if args.action == 'list':
        for serv_id in sorted(api.wlan_services(), key=int):
            print(describe(api.wlan_services()[serv_id]))
        return 0

    if args.action == 'aps':
        for mac, fields in sorted(api.access_points().items()):
            radios = ', '.join('%s ch %s clients %s' % (
                radio.get('freq_name'), radio.get('channel'), radio.get('rf_client_num'))
                for radio in fields.get('rf_entry', []))
            print('%s %-15s %s' % (mac, fields.get('ip'), radios))
        return 0

    if args.action == 'clients':
        for client in sorted(api.clients(), key=lambda row: row['mac'] or ''):
            radios = ', '.join('%s %s dBm %s' % (radio['freq_name'], radio['rssi'],
                                                radio['nego_rate'])
                               for radio in client['radios'])
            print('%-17s %-15s %-16s %-6s %s' % (
                client['mac'], client['ip'] or '-', client['ssid'] or '-',
                client['ap_name'] or '-', radios))
        return 0

    if args.action == 'balance':
        for key, value in sorted(api.balance_settings().items()):
            if key.startswith('.'):
                continue
            print('%-24s %s' % (key, value))
        mode = api.wireless_network_mode()
        print('%-24s %s (effective %s)' % ('wireless_network_mode',
                                           mode.get('wireless_network_mode'),
                                           mode.get('cur_wireless_network_mode')))
        return 0

    if args.action == 'roam':
        if not args.set:
            for key, value in sorted(api.roam_settings().items()):
                if key.startswith('.'):
                    continue
                print('%-40s %s' % (key, value if not isinstance(value, list) else ','.join(value)))
            return 0
        changes = {}
        for pair in args.set:
            if '=' not in pair:
                parser.error('--set needs FIELD=VALUE, got %r' % pair)
            key, value = pair.split('=', 1)
            changes[key.strip()] = value.strip()
        api.set_roam_settings(**changes)
        print('wrote %s' % ', '.join(sorted(changes)))
        return 0

    if args.action == 'add':
        if not args.values:
            parser.error('add needs an SSID')
        ssid = args.values[0]
        if args.wpa2:
            serv_id = api.add_wlan_service(
                ssid, encryption=ac_api.ENCRYPTION_WPA_WPA2_PSK, key=args.wpa2)
        elif args.wpa3:
            serv_id = api.add_wlan_service(
                ssid, encryption=ac_api.ENCRYPTION_WPA2_WPA3_SAE, key=args.wpa3)
        else:
            serv_id = api.add_wlan_service(ssid)
        print('created %s with serv_id %s' % (ssid, serv_id))
        return 0

    if not args.values:
        parser.error('delete needs at least one serv_id')
    api.delete_wlan_services(args.values)
    print('deleted serv_id %s' % ' '.join(args.values))
    return 0


if __name__ == '__main__':
    sys.exit(main())
