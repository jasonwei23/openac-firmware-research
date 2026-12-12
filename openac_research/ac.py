"""Run a CAPWAP AC that answers AP Discovery on UDP 5246.

    python3 -m openac_research.ac --ac-name OpenAC --seconds 60

Every received datagram is reported as one JSON line. Payloads and keys are
never printed. Discovery is answered in clear text; everything else is
accepted inside the DTLS 1.0 channel that shares the same UDP port.
"""
import argparse
import json
import pathlib
import sys
import threading

from . import capwap, radio, tuning
from .ac_service import serve
from .controller import Controller, WLAN_ENCRYPTIONS, psk_security_fields
from .crypto import RsaKey, pem_blocks


def report_wlan_summary(controller, interval):
    """Print what the APs report serving, so a push can be verified in the log."""
    def loop():
        while True:
            threading.Event().wait(interval)
            print(json.dumps(dict(event='ap_wlans', ap_wlans=controller.wlan_summary()),
                             sort_keys=True), flush=True)
    threading.Thread(target=loop, name='wlan-report', daemon=True).start()


def load_identity(private_key_path, certificate_path):
    """Load a PEM key and certificate pair for the DTLS handshake.

    Only PKCS#1 RSA keys are understood, which is what embedded images carry
    (`-----BEGIN RSA PRIVATE KEY-----`). The certificate is passed through as
    DER unchanged: presenting a vendor identity is the experiment, so nothing
    here rewrites it.
    """
    with open(private_key_path, 'rb') as handle:
        key_blocks = pem_blocks(handle.read())
    with open(certificate_path, 'rb') as handle:
        cert_blocks = pem_blocks(handle.read())
    raw_key = key_blocks.get('RSA PRIVATE KEY')
    if raw_key is None:
        raise ValueError('%s holds no RSA PRIVATE KEY block' % private_key_path)
    certificate = cert_blocks.get('CERTIFICATE')
    if certificate is None:
        raise ValueError('%s holds no CERTIFICATE block' % certificate_path)
    return RsaKey.from_private_der(raw_key), certificate


def ipv4(text):
    parts = text.split('.')
    if len(parts) != 4:
        raise argparse.ArgumentTypeError('Expected a dotted IPv4 address')
    try:
        raw = bytes(int(part, 10) for part in parts)
    except ValueError:
        raise argparse.ArgumentTypeError('Expected a dotted IPv4 address') from None
    if any(part > 255 for part in raw):
        raise argparse.ArgumentTypeError('IPv4 octet outside 0..255')
    return raw


RRM_RADIOS = ((1, tuning.BAND_2G, 19), (2, tuning.BAND_5G, 27))


def plan_from_rrm(path):
    """Turn the AC's own RRM settings into the per-radio block this AC pushes.

    The file is the `apmng_rrm` `settings` object, either the whole answer or the
    inner object. Radios are planned in order so two radios on one band never
    take the same channel, and the transmit power falls back to the values the
    two lab APs run at when the AC's power tuning is off.
    """
    with open(path, encoding='utf-8') as handle:
        recorded = json.load(handle)
    settings = recorded
    if isinstance(recorded.get('apmng_rrm'), dict):
        settings = recorded['apmng_rrm'].get('settings', settings)
    plans, used = [], {}
    for radio_id, band, default_power in RRM_RADIOS:
        plan = tuning.plan(settings, radio_id, band,
                           used_channels=tuple(used.get(band, ())),
                           default_power=default_power)
        used.setdefault(band, []).append(plan['channel'])
        # The radio block keeps the captured selector, which is the form's
        # "automatic"; the planned width in MHz is reported, not pushed.
        plans.append({key: value for key, value in plan.items() if key != 'bandwidth_mhz'})
    return plans


def parse_radio_spec(text):
    """Parse `radio_id:channel:power[:rssi_restrict:rssi_kick]` into keywords.

    Radio 2 is the 5 GHz one in every CAPWAP image examined so far, so the band
    that selects the captured rate block follows from the radio id.
    """
    fields = text.split(':')
    if len(fields) not in (3, 4, 5):
        raise ValueError('%r is not radio_id:channel:power[:rssi_restrict:rssi_kick]'
                         % text)
    try:
        radio_id, channel, power = (int(field, 0) for field in fields[:3])
    except ValueError:
        raise ValueError('%r has a non-numeric field' % text) from None
    if radio_id not in (1, 2):
        raise ValueError('radio id must be 1 (2.4 GHz) or 2 (5 GHz)')
    config = dict(radio_id=radio_id, channel=channel, tx_power_dbm=power,
                  band=radio_id)
    if len(fields) > 3:
        try:
            config['rssi_restrict'] = int(fields[3], 0)
        except ValueError:
            raise ValueError('%r has a non-numeric rssi_restrict' % text) from None
    if len(fields) > 4:
        try:
            config['rssi_kick'] = int(fields[4], 0)
        except ValueError:
            raise ValueError('%r has a non-numeric rssi_kick' % text) from None
    return config


def parse_radius(text):
    """Parse `IP[:PORT[:ACCT]]` into the dict private 99 needs for enterprise."""
    if not text:
        return None
    parts = text.split(':')
    if len(parts) > 3:
        raise ValueError('%r is not IP[:PORT[:ACCT]]' % text)
    radius = dict(ip=parts[0], port=1812, acct_port=0)
    try:
        if len(parts) > 1 and parts[1]:
            radius['port'] = int(parts[1], 0)
        if len(parts) > 2 and parts[2]:
            radius['acct_port'] = int(parts[2], 0)
    except ValueError:
        raise ValueError('%r has a non-numeric port' % text) from None
    return radius


def parse_bandwidth_limit(text):
    """Parse `UPLINK:DOWNLINK` in kbps into the pair private 69 carries."""
    if not text:
        return (0, 0)
    parts = text.split(':')
    if len(parts) != 2:
        raise ValueError('%r is not UPLINK:DOWNLINK' % text)
    try:
        uplink, downlink = int(parts[0], 0), int(parts[1], 0)
    except ValueError:
        raise ValueError('%r has a non-numeric limit' % text) from None
    for value in (uplink, downlink):
        if not 0 <= value <= 0xffffffff:
            raise ValueError('%r is out of range' % text)
    return (uplink, downlink)


def parse_removals(specs):
    """Parse `RADIO:WLAN` pairs into (radio_id, wlan_id) for element 1027."""
    removals = []
    for spec in specs:
        parts = spec.split(':')
        if len(parts) != 2:
            raise ValueError('%r is not RADIO:WLAN' % spec)
        try:
            radio_id, wlan_id = int(parts[0], 0), int(parts[1], 0)
        except ValueError:
            raise ValueError('%r has a non-numeric id' % spec) from None
        for value in (radio_id, wlan_id):
            if not 0 < value < 256:
                raise ValueError('%r is out of range' % spec)
        removals.append((radio_id, wlan_id))
    return removals


def parse_wlan_spec(text):
    """Parse `SSID:PSK[:ENCRYPTION[:VLAN]]` into keywords for one WLAN.

    Encryption uses the AC's own enum (0 open, 1 WPA/WPA2-PSK, 4 WPA2/WPA3-SAE)
    and defaults to 1; an empty PSK means an open network only when encryption
    is 0, which the caller decides.
    """
    fields = text.split(':', 3)
    if len(fields) < 2:
        raise ValueError('%r is not SSID:PSK[:ENCRYPTION[:VLAN]]' % text)
    spec = dict(ssid=fields[0], psk=fields[1], encryption=1, vlan=0)
    if len(fields) > 2 and fields[2]:
        try:
            spec['encryption'] = int(fields[2], 0)
        except ValueError:
            raise ValueError('%r has a non-numeric encryption' % text) from None
    if len(fields) > 3 and fields[3]:
        try:
            spec['vlan'] = int(fields[3], 0)
        except ValueError:
            raise ValueError('%r has a non-numeric VLAN' % text) from None
    if spec['encryption'] not in WLAN_ENCRYPTIONS:
        raise ValueError('encryption must be one of %s' % (WLAN_ENCRYPTIONS,))
    return spec


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--bind', default='0.0.0.0', help='Local address (default 0.0.0.0)')
    parser.add_argument('--port', type=int, default=capwap.CONTROL_PORT,
                        help='UDP control port (default 5246)')
    parser.add_argument('--bind-device',
                        help='Lab only: bind the UDP socket to this interface, which is how '
                             'a stand-in AC answers as the real one at layer 2')
    parser.add_argument('--ac-name', default='OpenAC', help='AC Name element value')
    parser.add_argument('--control-ipv4', type=ipv4,
                        help='Advertise this CAPWAP Control IPv4 Address in Discovery Response')
    parser.add_argument('--seconds', type=float, help='Stop after this many seconds')
    parser.add_argument('--once', action='store_true', help='Stop after the first reply')
    parser.add_argument('--report', type=float, metavar='SECONDS',
                        help='Print what each AP reports serving, this often')
    parser.add_argument('--allow-plaintext-control', action='store_true',
                        help='Lab only: answer Join/Configure outside DTLS')
    parser.add_argument('--discovery-template',
                        help='Lab only: answer Discovery with a recorded Discovery Response, '
                             'patching the sequence number')
    parser.add_argument('--config-template',
                        help='Lab only: replay the Configuration Update Requests recorded by '
                             'tools/decode_capwap_session.py --templates')
    parser.add_argument('--drop-private', metavar='TYPES',
                        help='lab only: leave these private types out of the '
                             'recorded sequence, comma separated')
    parser.add_argument('--exact-sequence', action='store_true',
                        help='replay the captured Configuration Update sequence '
                             'verbatim instead of the generated payloads')
    parser.add_argument('--vendor-status', action='store_true',
                        help='answer the Configuration Status Request with the recorded '
                             'vendor block (elements 16, 40, 2, private 118, private 61, '
                             '12 and private 38) instead of an idle-timeout element')
    parser.add_argument('--status-template',
                        help='Lab only: answer Configuration Status with a recorded response')
    parser.add_argument('--join-template',
                        help='Lab only: answer Join with a recorded Join Response, patching the '
                             'sequence number')
    parser.add_argument('--private-key',
                        help='Lab only: PEM PKCS#1 private key for the DTLS handshake')
    parser.add_argument('--certificate',
                        help='Lab only: PEM certificate matching --private-key')
    parser.add_argument('--wlan', action='append', default=[], metavar='SSID:PSK[:ENC[:VLAN]]',
                        help='push this wireless service once the AP reaches Run, repeatable; '
                             'encryption uses the AC enum (0 open, 1 WPA/WPA2-PSK, 4 WPA2/WPA3-SAE)')
    parser.add_argument('--ssid', help='Push this SSID once the AP reaches Run')
    parser.add_argument('--psk', default='', help='WPA passphrase for --ssid')
    parser.add_argument('--radius', metavar='IP[:PORT[:ACCT]]',
                        help='RADIUS server for enterprise services, default port 1812 '
                             'and accounting 0; a service with encryption 2 uses it as '
                             'the server and its PSK field as the shared key')
    parser.add_argument('--bw-limit', metavar='UPLINK:DOWNLINK',
                        help='per-client bandwidth control in kbps for every service, '
                             'as uplink:downlink (e.g. 5000:2000); omit for unlimited')
    parser.add_argument('--hidden-ssid', action='store_true',
                        help='set Suppress SSID, hiding the pushed WLAN from scans')
    parser.add_argument('--encryption', type=int, default=1,
                        help='security mode in private 99, the AC UI enum: '
                             '0 open, 1 WPA/WPA2-PSK, 4 WPA2/WPA3-SAE (default 1)')
    parser.add_argument('--post-checksum', metavar='HEX',
                        help='send private 65 with these 16 bytes; with --system-push it '
                             'closes that burst, the way the vendor ends an adoption, and '
                             'without it, it follows a batch of removals')
    parser.add_argument('--wlan-remove', action='append', default=[], metavar='RADIO:WLAN',
                        help='delete one service from one radio with element 1027, as the '
                             'vendor does when a service is removed (repeatable, e.g. '
                             '--wlan-remove 1:1)')
    parser.add_argument('--wlan-encoding', choices=('vendor', 'rfc'), default='vendor',
                        help='vendor: bytes captured from a real AC (default); '
                             'rfc: the earlier synthetic layout')
    parser.add_argument('--vlan', type=int, default=1, help='VLAN candidate (default 1)')
    parser.add_argument('--wlan-id', type=int, default=1, help='WLAN ID (default 1)')
    parser.add_argument('--radio-id', type=int, default=1, help='Radio ID (default 1)')
    parser.add_argument('--auth-type', type=int, default=3,
                        help='authType byte; AC100 UI: 1 WPA, 2 WPA2, 3 auto (default 3)')
    parser.add_argument('--enc-alg', type=int, default=2,
                        help='encAlg byte; AC100 UI: 0 auto, 1 TKIP, 2 AES (default 2)')
    parser.add_argument('--system-push', action='store_true',
                        help='push the system configuration a real AC sends before the '
                             'radio block (27 vendor payloads)')
    parser.add_argument('--ac-mac', metavar='MAC',
                        help='MAC written into the ac_info element of a recorded Join '
                             'Response, so the AP sees this AC and not the vendor one')
    parser.add_argument('--roam', action='store_true',
                        help='push the roaming control block (private 87) once the AP is '
                             'in Run, using the thresholds of a live AC100')
    parser.add_argument('--roam-trigger', type=int, metavar='DBM',
                        help='roaming trigger for both bands when --roam is given')
    parser.add_argument('--rrm', metavar='FILE',
                        help='plan both radios from the AC\'s own RRM settings, as the '
                             'JSON of its apmng_rrm settings object; overrides --radio')
    parser.add_argument('--rates', metavar='FILE',
                        help='JSON from `ac_wlan.py rates`; the per-radio rate '
                             'elements are built from it instead of replayed')
    parser.add_argument('--defences', metavar='FILE',
                        help='JSON from `ac_wlan.py defences`; the four per-AP '
                             'defence payloads are built from each AP\'s bindings '
                             'instead of replayed (needs --system-push)')
    parser.add_argument('--free-auth', metavar='FILE',
                        help='JSON from `ac_wlan.py free`; the two private-42 '
                             'free-auth rule tables are built from these policies '
                             'instead of replayed (needs --system-push '
                             '--exact-sequence, the only push that carries 42)')
    parser.add_argument('--radio', action='append', default=[], metavar='RADIO:CH:POWER',
                        help='per-radio configuration pushed once the AP is in Run, '
                             'as radio_id:channel:tx_power_dbm (repeatable, e.g. '
                             '--radio 1:6:19 --radio 2:52:27); optional trailing '
                             'fields are rssi_restrict:rssi_kick, for weak-signal kick')
    args = parser.parse_args(argv)
    limit = parse_bandwidth_limit(args.bw_limit)
    radius = parse_radius(args.radius)

    ac_mac = args.ac_mac
    system_config = None
    if args.system_push:
        system_config = {}
    if args.exact_sequence:
        system_config = dict(recorded=True)
        if args.drop_private:
            system_config['drop'] = [int(value, 0) for value in
                                     args.drop_private.replace(' ', '').split(',') if value]
    roam_control = None
    if args.roam:
        roam_control = {}
        if args.roam_trigger is not None:
            roam_control.update(band2_trigger=args.roam_trigger,
                                band5_trigger=args.roam_trigger)
    try:
        radio_config = [parse_radio_spec(spec) for spec in args.radio]
    except ValueError as exc:
        print('Bad --radio: %s' % exc, file=sys.stderr)
        return 2
    config_checksum = None
    if args.post_checksum:
        try:
            config_checksum = bytes.fromhex(args.post_checksum)
        except ValueError:
            print('--post-checksum needs sixteen bytes of hex', file=sys.stderr)
            return 2
        if len(config_checksum) != 16:
            print('--post-checksum needs sixteen bytes of hex', file=sys.stderr)
            return 2
        if system_config is not None:
            # With a system push the checksum belongs at the end of that burst,
            # where the vendor puts it, rather than after every service.
            system_config['checksum'] = config_checksum
            config_checksum = None
    if args.rrm:
        try:
            radio_config = plan_from_rrm(args.rrm)
        except (OSError, ValueError, KeyError) as exc:
            print('Bad --rrm: %s' % exc, file=sys.stderr)
            return 2

    wlan_config = []
    try:
        wlan_specs = [parse_wlan_spec(spec) for spec in args.wlan]
    except ValueError as exc:
        print('Bad --wlan: %s' % exc, file=sys.stderr)
        return 2
    for index, spec in enumerate(wlan_specs):
        radio_id = args.radio_id
        wlan_id = args.wlan_id + index
        security = psk_security_fields(99, radio_id, wlan_id,
                                       auth_type=args.auth_type,
                                       encryption_algorithm=args.enc_alg,
                                       vlan_candidate=spec['vlan'])
        key = b'' if spec['encryption'] == 0 else spec['psk'].encode('utf-8')
        wlan_config.append(dict(radio_id=radio_id, wlan_id=wlan_id,
                                ssid=spec['ssid'].encode('utf-8'), key=b'',
                                psk=spec['psk'].encode('utf-8'),
                                encryption=spec['encryption'],
                                vlan=spec['vlan'],
                                hidden=bool(args.hidden_ssid),
                                uplink=limit[0], downlink=limit[1],
                                radius=radius,
                                suppress_ssid=1 if args.hidden_ssid else 0,
                                security=dict(private_type=99, fields=security, secret=key)))
    if args.ssid:
        security = psk_security_fields(99, args.radio_id, args.wlan_id,
                                       auth_type=args.auth_type,
                                       encryption_algorithm=args.enc_alg,
                                       vlan_candidate=args.vlan)
        wlan_config.append(dict(radio_id=args.radio_id, wlan_id=args.wlan_id,
                                ssid=args.ssid.encode('utf-8'), key=b'',
                                psk=args.psk.encode('utf-8'),
                                encryption=args.encryption,
                                vlan=args.vlan,
                                hidden=bool(args.hidden_ssid),
                                uplink=limit[0], downlink=limit[1],
                                suppress_ssid=1 if args.hidden_ssid else 0,
                                security=dict(private_type=99, fields=security,
                                              secret=args.psk.encode('utf-8'))))
    template = None
    if args.discovery_template:
        try:
            with open(args.discovery_template, 'rb') as handle:
                template = handle.read()
        except OSError as exc:
            print('Cannot read %s: %s' % (args.discovery_template, exc.strerror),
                  file=sys.stderr)
            return 2
    config_template = []
    if args.config_template:
        try:
            with open(args.config_template) as handle:
                recorded = json.load(handle)
            config_template = [bytes.fromhex(message['hex'])
                               for message in recorded['messages']]
        except (OSError, ValueError, KeyError, TypeError) as exc:
            print('Cannot read %s: %s' % (args.config_template, exc), file=sys.stderr)
            return 2
        if radio_config:
            # A recorded sequence only takes effect in the order the vendor sent
            # it, so our radio settings replace the recorded ones in place
            # instead of being pushed on their own afterwards.
            config_template = radio.override_config_template(
                config_template, {config['radio_id']: config for config in radio_config})
            radio_config = []
    status_template = None
    if args.status_template:
        try:
            with open(args.status_template) as handle:
                recorded = json.load(handle)
            status_template = bytes.fromhex(recorded['status_response'])
        except (OSError, ValueError, KeyError, TypeError) as exc:
            print('Cannot read %s: %s' % (args.status_template, exc), file=sys.stderr)
            return 2
    join_template = None
    if args.join_template:
        try:
            with open(args.join_template) as handle:
                recorded = json.load(handle)
            join_template = bytes.fromhex(recorded['join_response'])
        except (OSError, ValueError, KeyError, TypeError) as exc:
            print('Cannot read %s: %s' % (args.join_template, exc), file=sys.stderr)
            return 2
    private_key = certificate = None
    if bool(args.private_key) != bool(args.certificate):
        print('--private-key and --certificate go together', file=sys.stderr)
        return 2
    if args.private_key:
        try:
            private_key, certificate = load_identity(args.private_key, args.certificate)
        except (OSError, ValueError) as exc:
            print('Cannot load the DTLS identity: %s' % exc, file=sys.stderr)
            return 2
    controller = Controller(ac_name=args.ac_name, control_ipv4=args.control_ipv4,
                            allow_plaintext_control=args.allow_plaintext_control,
                            wlan_config=wlan_config,
                         wlan_remove=parse_removals(args.wlan_remove),
                         vendor_status=args.vendor_status,
                         config_checksum=config_checksum,
                         discovery_template=template,
                            config_template=config_template, join_template=join_template,
                            status_template=status_template,
                            wlan_encoding=args.wlan_encoding,
                            radio_config=radio_config, roam_control=roam_control,
                            system_config=system_config, ac_mac=ac_mac,
                            private_key=private_key, certificate=certificate)
    rates = None
    if args.rates:
        try:
            rates = json.loads(pathlib.Path(args.rates).read_text(encoding='utf-8'))
        except (OSError, ValueError) as exc:
            print('Cannot read %s: %s' % (args.rates, exc), file=sys.stderr)
            return 2
        if not isinstance(rates, dict) or not rates:
            print('--rates needs the JSON `ac_wlan.py rates` prints', file=sys.stderr)
            return 2
        for entry in radio_config:
            entry['rates'] = rates
    if args.defences:
        if system_config is None:
            print('--defences needs --system-push', file=sys.stderr)
            return 2
        try:
            defences = json.loads(pathlib.Path(args.defences).read_text(encoding='utf-8'))
        except (OSError, ValueError) as exc:
            print('Cannot read %s: %s' % (args.defences, exc), file=sys.stderr)
            return 2
        if not isinstance(defences, dict) or not defences:
            print('--defences needs the JSON `ac_wlan.py defences` prints', file=sys.stderr)
            return 2
        # The controller already holds this dict, so the defences have to go
        # into it rather than into a copy of it.
        system_config['defences'] = defences
        print('The four defence payloads will follow the AP\'s own bindings, for %d APs'
              % len(defences), file=sys.stderr)
    if args.free_auth:
        if system_config is None or not system_config.get('recorded'):
            print('--free-auth needs --system-push --exact-sequence', file=sys.stderr)
            return 2
        try:
            policies = json.loads(pathlib.Path(args.free_auth).read_text(encoding='utf-8'))
        except (OSError, ValueError) as exc:
            print('Cannot read %s: %s' % (args.free_auth, exc), file=sys.stderr)
            return 2
        if not isinstance(policies, list) or not policies:
            print('--free-auth needs the JSON `ac_wlan.py free` prints', file=sys.stderr)
            return 2
        system_config['free_auth'] = policies
        print('The two private-42 rule tables will follow the AC\'s %d free-auth policies'
              % len(policies), file=sys.stderr)

    print('OpenAC: answering Discovery on %s:%d as %r' % (args.bind, args.port, args.ac_name),
          file=sys.stderr)
    if not args.allow_plaintext_control:
        print('Discovery is answered in clear text; Join and the rest are accepted '
              'over the DTLS 1.0 channel on the same port.', file=sys.stderr)
    if radio_config:
        print('Per-radio configuration will be pushed first: %s'
              % ', '.join('radio %(radio_id)d ch%(channel)d %(tx_power_dbm)ddBm' % c
                          for c in radio_config), file=sys.stderr)
    if wlan_config:
        print('WLAN %r will be pushed after the AP reaches Run.' % args.ssid,
              file=sys.stderr)
    if args.report:
        report_wlan_summary(controller, args.report)
    try:
        serve(controller, bind=args.bind, port=args.port, seconds=args.seconds,
              device=args.bind_device, stop_after_reply=args.once,
              on_event=lambda event: print(json.dumps(event, sort_keys=True), flush=True))
    except OSError as exc:
        print('Cannot listen on %s:%d: %s' % (args.bind, args.port, exc.strerror),
              file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        return 0
    return 0


if __name__ == '__main__':
    sys.exit(main())
