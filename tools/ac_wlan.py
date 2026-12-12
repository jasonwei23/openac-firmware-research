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
    python tools/ac_wlan.py --host 192.168.99.253 --password ... free

The password is taken from --password, then $AC_PASSWORD, then a prompt, so it
never has to sit in a shell history.
"""
import argparse
import getpass
import json
import os
import pathlib
import sys
import time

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
                                           'users', 'rates', 'defences', 'auth', 'free',
                                           'save'))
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
    parser.add_argument('--add', metavar='KIND:NAME=VALUE',
                        help='defences: add a DHCP server (`dhcp:NAME=ADDRESS`) or an '
                             'ARP/ND entry (`arp:NAME=IP/MAC`)')
    parser.add_argument('--bind', metavar='KIND:IDS:APS',
                        help='defences: bind entries to APs, e.g. `dhcp:0,1:0` or '
                             '`arp:0:0,1`')
    parser.add_argument('--tune', action='store_true',
                        help='rrm: press 立即调优 and wait; about five minutes, and it '
                             'moves every AP to a new channel')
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
        if args.tune:
            print('tuning: %s' % api.start_rrm_tune(), file=sys.stderr)
            for step in range(1, 41):
                time.sleep(15)
                status = api.rrm_status()
                if step % 4 == 0:
                    print('  t+%ds %s' % (step * 15, status), file=sys.stderr)
            for mac, ap in sorted(api.access_points().items()):
                for radio in ap.get('rf_entry') or []:
                    print('%-18s %-7s channel %-4s load %s'
                          % (mac, radio.get('freq_name'), radio.get('channel'),
                             radio.get('channel_load')))
            return 0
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

    if args.action == 'defences':
        if args.bind:
            target = args.bind.split(':')
            if len(target) < 2:
                parser.error('defences --bind needs module:id[,id]:ap_id, e.g. '
                             'dhcp:0:0 or arp:0,1:1')
            module, ids, aps = target[0], target[1].split(','), target[2].split(',')
            if module == 'dhcp':
                api.bind_dhcp_servers(ids, aps)
            elif module == 'arp':
                api.bind_arp_bindings(ids, aps)
            else:
                parser.error('defences --bind takes dhcp or arp, not %r' % module)
            print('bound %s %s to AP %s' % (module, ','.join(ids), ','.join(aps)),
                  file=sys.stderr)
        if args.add:
            kind, _, value = args.add.partition(':')
            if kind == 'dhcp':
                name, _, address = value.partition('=')
                print('added DHCP server %s as %s' % (name, api.add_dhcp_server(
                    name, address, 'mac' if ':' in address or '-' in address else 'ip')),
                    file=sys.stderr)
            elif kind == 'arp':
                name, _, rest = value.partition('=')
                ip, _, mac = rest.partition('/')
                print('added ARP entry %s as %s' % (name, api.add_arp_binding(name, ip, mac)),
                      file=sys.stderr)
            else:
                parser.error('defences --add takes dhcp or arp')
        for module, label in (('apmng_dhcp_defense', 'DHCP'),
                              ('apmng_arpdefend', 'ARP/ND')):
            print('%s defence, per AP:' % label, file=sys.stderr)
            for ap in api.defence_aps(module):
                print('  %-18s %-6s bound %-2s enable %s'
                      % (ap['mac'], ap['ap_id'], ap['bound'], ap['enabled']),
                      file=sys.stderr)
        for server in api.dhcp_servers():
            print('  server %-2s %-18s %-4s %-16s %s'
                  % (server['svr_id'], server['name'], server['addr_type'],
                     server['ip'] or server['mac'], server['bound']), file=sys.stderr)
        for entry in api.arp_bindings():
            print('  entry  %-2s %-18s %-16s %s %s'
                  % (entry['arp_id'], entry['name'], entry['ip'], entry['mac'],
                     entry['bound']), file=sys.stderr)
        # The JSON is what `--defences FILE` takes, so it goes to stdout alone.
        print(json.dumps(api.defence_plan(), indent=1, sort_keys=True))
        return 0

    if args.action == 'auth':
        if args.set:
            changes = {}
            for pair in args.set:
                if '=' not in pair:
                    parser.error('auth --set needs field=value, got %r' % pair)
                key, value = pair.split('=', 1)
                changes[key] = value
            unknown = sorted(set(changes) - {'auth_mode'})
            if unknown:
                parser.error('auth --set takes auth_mode, not %s' % ', '.join(unknown))
            print('wrote auth_mode=%s' % api.set_mac_auth_mode(changes['auth_mode']),
                  file=sys.stderr)
        print('mac authentication mode: %s' % api.mac_auth_mode())
        for label, rows in (('mac_auth_list', api.mac_auth_entries()),
                            ('free_auth_list', api.free_auth_policies()),
                            ('jump_page_list', api.jump_pages()),
                            ('portal_auth_list', api.portal_auth_rules()),
                            ('server_group_list', api.server_groups()),
                            ('auth_session_list', api.auth_sessions()),
                            ('nonsense_list', api.nonsense_users())):
            print('%-18s %d' % (label, len(rows)))
            for row in rows:
                keys = ('id', 'name', 'ssid', 'mac', 'username', 'ip', 'status',
                        'enable', 'match_type', 'protocol', 'flag')
                print('  %s' % ', '.join('%s=%s' % (key, row[key]) for key in keys
                                         if row.get(key) not in (None, '')))
        return 0

    if args.action == 'free':
        rows = api.free_auth_policies()
        for row in rows:
            ports = '%s -> %s' % (row.get('src_port') or '-', row.get('dst_port') or '-')
            sets = '%s -> %s' % (row.get('src_ip_set') or '-', row.get('dst_ip_set') or '-')
            print('%-6s %-16s %-9s %-6s %s %s %s'
                  % (row.get('id'), row.get('name'), row.get('match_type'),
                     row.get('protocol'), ports, sets,
                     'on' if row.get('enable') == 'on' else 'off'), file=sys.stderr)
        # The JSON is what `--free-auth FILE` takes, so it goes to stdout alone.
        print(json.dumps(rows, indent=1, sort_keys=True))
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
