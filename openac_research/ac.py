"""Run a CAPWAP AC that answers AP Discovery on UDP 5246.

    python3 -m openac_research.ac --ac-name OpenAC --seconds 60

Every received datagram is reported as one JSON line. Payloads and keys are
never printed. Discovery is answered in clear text; everything else is
accepted inside the DTLS 1.0 channel that shares the same UDP port.
"""
import argparse
import json
import sys

from . import capwap
from .ac_service import serve
from .controller import Controller, psk_security_fields
from .crypto import RsaKey, pem_blocks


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
    parser.add_argument('--allow-plaintext-control', action='store_true',
                        help='Lab only: answer Join/Configure outside DTLS')
    parser.add_argument('--discovery-template',
                        help='Lab only: answer Discovery with a recorded Discovery Response, '
                             'patching the sequence number')
    parser.add_argument('--config-template',
                        help='Lab only: replay the Configuration Update Requests recorded by '
                             'tools/decode_capwap_session.py --templates')
    parser.add_argument('--status-template',
                        help='Lab only: answer Configuration Status with a recorded response')
    parser.add_argument('--join-template',
                        help='Lab only: answer Join with a recorded Join Response, patching the '
                             'sequence number')
    parser.add_argument('--private-key',
                        help='Lab only: PEM PKCS#1 private key for the DTLS handshake')
    parser.add_argument('--certificate',
                        help='Lab only: PEM certificate matching --private-key')
    parser.add_argument('--ssid', help='Push this SSID once the AP reaches Run')
    parser.add_argument('--psk', default='', help='WPA passphrase for --ssid')
    parser.add_argument('--hidden-ssid', action='store_true',
                        help='set Suppress SSID, hiding the pushed WLAN from scans')
    parser.add_argument('--security-index', type=int, default=5,
                        help='security block index inside private 99; the vendor AC used '
                             '1 and 4 for its two WLANs (default 5)')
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
    args = parser.parse_args(argv)

    wlan_config = []
    if args.ssid:
        security = psk_security_fields(99, args.radio_id, args.wlan_id,
                                       auth_type=args.auth_type,
                                       encryption_algorithm=args.enc_alg,
                                       vlan_candidate=args.vlan)
        wlan_config.append(dict(radio_id=args.radio_id, wlan_id=args.wlan_id,
                                ssid=args.ssid.encode('utf-8'), key=b'',
                                psk=args.psk.encode('utf-8'),
                                security_index=args.security_index,
                                vlan=args.vlan,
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
                            wlan_config=wlan_config, discovery_template=template,
                            config_template=config_template, join_template=join_template,
                            status_template=status_template,
                            wlan_encoding=args.wlan_encoding,
                            private_key=private_key, certificate=certificate)
    print('OpenAC: answering Discovery on %s:%d as %r' % (args.bind, args.port, args.ac_name),
          file=sys.stderr)
    if not args.allow_plaintext_control:
        print('Discovery is answered in clear text; Join and the rest are accepted '
              'over the DTLS 1.0 channel on the same port.', file=sys.stderr)
    if wlan_config:
        print('WLAN %r will be pushed after the AP reaches Run.' % args.ssid,
              file=sys.stderr)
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
