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
import json
import os
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from openac_research import ac_api


def _apply(pairs, settings):
    """Return `settings` with the FIELD=VALUE pairs applied."""
    for pair in pairs:
        if '=' not in pair:
            raise SystemExit('--set needs FIELD=VALUE, got %r' % pair)
        key, value = pair.split('=', 1)
        settings[key.strip()] = value.strip()
    return settings


def describe(fields):
    return '%-4s %-32s enc=%s brd=%s %s' % (
        fields.get('serv_id'), fields.get('ssid'), fields.get('encryption'),
        fields.get('ssidbrd'), 'on' if fields.get('enable') == 'on' else 'off')


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument('action', choices=('list', 'add', 'delete', 'aps', 'clients', 'roam',
                                           'balance', 'rrm', 'igmp', 'band', 'radius',
                                           'users', 'rates', 'save'))
    parser.add_argument('values', nargs='*', help='SSID for add, serv_ids for delete')
    parser.add_argument('--host', default=os.environ.get('AC_HOST', '192.168.99.253'))
    parser.add_argument('--user', default='admin')
    parser.add_argument('--password', default=os.environ.get('AC_PASSWORD'))
    parser.add_argument('--open', action='store_true', help='add an open network')
    parser.add_argument('--wpa2', metavar='PSK', help='add a WPA/WPA2-PSK network')
    parser.add_argument('--wpa3', metavar='PSK', help='add a WPA2/WPA3-SAE network')
    parser.add_argument('--radius', metavar='IP[:PORT[:ACCT]]',
                        help='add --ent: RADIUS server, default port 1812')
    parser.add_argument('--ent', metavar='SHARED_KEY',
                        help='add a WPA/WPA2-Enterprise network using --radius')
    parser.add_argument('--mac', metavar='MAC', help='users add: the address to authorise')
    parser.add_argument('--name', help='users add: a label for the entry')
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
        if args.set:
            print('wrote %s' % ', '.join(sorted(api.set_balance_settings(
                **dict(pair.split('=', 1) for pair in args.set)))))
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

    def dump(title, settings, skip=('.')):
        print(title)
        for key, value in sorted(settings.items()):
            if key.startswith(skip):
                continue
            print('  %-24s %s' % (key, value if not isinstance(value, list) else ','.join(value)))

    if args.action == 'rrm':
        if args.set:
            api.call({'method': 'set', 'apmng_rrm': {'settings': _apply(args.set, api.call(
                {'method': 'get', 'apmng_rrm': {'name': 'settings'}})['apmng_rrm']['settings'])}})
            print('wrote %s' % ', '.join(pair.split('=', 1)[0] for pair in args.set))
            return 0
        dump('radio tuning (apmng_rrm settings)',
             api.call({'method': 'get', 'apmng_rrm': {'name': 'settings'}})['apmng_rrm']['settings'])
        return 0

    if args.action == 'igmp':
        if args.set:
            print('wrote %s' % ', '.join(sorted(api.set_igmp_settings(
                **dict(pair.split('=', 1) for pair in args.set)))))
            return 0
        dump('multicast (apmng_wserv igmp_settings)', api.igmp_settings())
        return 0

    if args.action == 'band':
        if args.set:
            print('wrote %s' % ', '.join(sorted(api.set_band_navigation_settings(
                **dict(pair.split('=', 1) for pair in args.set)))))
            return 0
        dump('band steering (apmng_band_navigation settings)',
             api.band_navigation_settings())
        return 0

    if args.action == 'radius':
        if args.set or (args.values and args.values[0] == 'add'):
            if len(args.values) < 3:
                parser.error('radius add needs NAME ADDRESS KEY')
            print('created radius server %s' % api.add_radius_server(
                args.values[1], args.values[2], args.values[3]))
            return 0
        if args.values:
            api.delete_radius_servers(args.values)
            print('deleted radius entry %s' % ' '.join(args.values))
            return 0
        for index, server in sorted(api.radius_servers().items(), key=lambda row: int(row[0])):
            print('%-4s %-20s %-16s auth %-5s acct %-5s %s' % (
                index, server.get('server_name'), server.get('server_addr'),
                server.get('auth_port'), server.get('account_port'),
                server.get('radius_auth_type')))
        return 0

    if args.action == 'users':
        if args.mac:
            print('authorised %s as entry %s' % (args.mac, api.add_mac_user(args.mac, args.name or '')))
            return 0
        if args.values:
            api.delete_auth_users(args.values)
            print('deleted user entry %s' % ' '.join(args.values))
            return 0
        for index, user in sorted(api.auth_users().items(), key=lambda row: int(row[0])):
            print('%-4s %-18s %-20s %s' % (index, user.get('username'),
                                            user.get('name'), user.get('enable')))
        return 0

    if args.action == 'rates':
        settings = api.rate_settings()
        if args.set:
            changes = {}
            for pair in args.set:
                if '.' not in pair or '=' not in pair:
                    parser.error('rates --set needs entry.field=JSON, got %r' % pair)
                target, value = pair.split('=', 1)
                entry, field = target.split('.', 1)
                changes.setdefault(entry, dict(settings.get(entry) or {}))[field] = json.loads(value)
            api.set_rate_settings(**changes)
            settings = api.rate_settings()
            print('wrote %s' % ', '.join(sorted(changes)))
        for name in sorted(settings):
            fields = {key: value for key, value in settings[name].items()
                      if not key.startswith('.')}
            print('%-10s %s' % (name, json.dumps(fields, sort_keys=True)))
        return 0

    if args.action == 'save':
        print('saved %s' % api.save_config())
        return 0

    if args.action == 'add':
        if not args.values:
            parser.error('add needs an SSID')
        ssid = args.values[0]
        if args.ent:
            if not args.radius:
                parser.error('--ent needs --radius IP[:PORT[:ACCT]]')
            ip, _, ports = args.radius.partition(':')
            port, _, acct = ports.partition(':')
            serv_id = api.add_wlan_service(
                ssid, encryption=ac_api.ENCRYPTION_WPA_ENTERPRISE, key=args.ent,
                radius_ip=ip, radius_port=port or '1812', radius_acct_port=acct or '0',
                key_update_interval=86400, radius_pwd=args.ent)
        elif args.wpa2:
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
