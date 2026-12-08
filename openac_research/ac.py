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
    parser.add_argument('--ac-name', default='OpenAC', help='AC Name element value')
    parser.add_argument('--control-ipv4', type=ipv4,
                        help='Advertise this CAPWAP Control IPv4 Address in Discovery Response')
    parser.add_argument('--seconds', type=float, help='Stop after this many seconds')
    parser.add_argument('--once', action='store_true', help='Stop after the first reply')
    parser.add_argument('--allow-plaintext-control', action='store_true',
                        help='Lab only: answer Join/Configure outside DTLS')
    parser.add_argument('--ssid', help='Push this SSID once the AP reaches Run')
    parser.add_argument('--psk', default='', help='WPA passphrase for --ssid')
    parser.add_argument('--vlan', type=int, default=1, help='VLAN candidate (default 1)')
    parser.add_argument('--wlan-id', type=int, default=1, help='WLAN ID (default 1)')
    parser.add_argument('--radio-id', type=int, default=1, help='Radio ID (default 1)')
    parser.add_argument('--auth-type', type=int, default=2,
                        help='authType byte; the enum meanings are unverified (default 2)')
    parser.add_argument('--enc-alg', type=int, default=2,
                        help='encAlg byte; the enum meanings are unverified (default 2)')
    parser.add_argument('--web-port', type=int,
                        help='Serve the read-only dashboard on this TCP port')
    parser.add_argument('--web-host', default='127.0.0.1',
                        help='Dashboard bind address (default 127.0.0.1)')
    parser.add_argument('--demo', action='store_true',
                        help='Fill the dashboard with synthetic samples, labelled as such')
    args = parser.parse_args(argv)

    wlan_config = []
    if args.ssid:
        security = psk_security_fields(99, args.radio_id, args.wlan_id,
                                       auth_type=args.auth_type,
                                       encryption_algorithm=args.enc_alg,
                                       vlan_candidate=args.vlan)
        wlan_config.append(dict(radio_id=args.radio_id, wlan_id=args.wlan_id,
                                ssid=args.ssid.encode('utf-8'), key=b'',
                                security=dict(private_type=99, fields=security,
                                              secret=args.psk.encode('utf-8'))))
    # The dashboard is imported only when asked for: it needs http.server, which
    # minimal Python builds on embedded hosts (OpenWrt python3-light) leave out,
    # and the control plane itself must still start there.
    telemetry = None
    if args.web_port is not None:
        from .webui import Telemetry, serve_dashboard
        telemetry = Telemetry()
        if args.demo:
            telemetry.fill_demo()
        serve_dashboard(telemetry, port=args.web_port, host=args.web_host)
        print('Dashboard: http://%s:%d/' % (args.web_host, args.web_port), file=sys.stderr)
    elif args.demo:
        parser.error('--demo only makes sense together with --web-port')
    controller = Controller(ac_name=args.ac_name, control_ipv4=args.control_ipv4,
                            allow_plaintext_control=args.allow_plaintext_control,
                            wlan_config=wlan_config, telemetry=telemetry)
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
              stop_after_reply=args.once,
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
