"""End-to-end DTLS check driven by an independent TLS implementation.

The AC is started as a real process and exercised by ``gnutls-cli``, which is
the TLS library the vendor AC links. The test is skipped when that binary is
missing, so the offline suites still pass on machines without it; CI installs
``gnutls-bin`` on Linux to run it for real.
"""
import json
import pathlib
import shutil
import socket
import subprocess
import sys
import threading
import time
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from openac_research import capwap

GNUTLS = shutil.which('gnutls-cli')
CAPWAP_DTLS_HEADER = b'\x01\x00\x00\x00'
# The server only speaks DTLS 1.0, so the peer is pinned to it. Which spelling
# works depends on how the local GnuTLS was built: Ubuntu 24.04 ships a build
# with DTLS 1.0 compiled out, where every one of these is accepted by the
# parser but leaves an empty protocol set.
PRIORITY_CANDIDATES = (
    'NORMAL:-VERS-ALL:+VERS-DTLS1.0',
    'NORMAL:-VERS-ALL:+VERS-DTLS1.0:+VERS-TLS1.0',
    'NONE:+VERS-DTLS1.0:+AES-128-CBC:+SHA1:+SIGN-RSA-SHA1:+COMP-NULL:+CTYPE-X509',
)


def free_udp_port():
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.bind(('127.0.0.1', 0))
        return sock.getsockname()[1]
    finally:
        sock.close()


class CapwapDtlsProxy:
    """Relay that adds and strips the CAPWAP DTLS header, as the AP does."""

    def __init__(self, listen_port, ac_port, prefix=CAPWAP_DTLS_HEADER):
        self.listen_port = listen_port
        self.ac_port = ac_port
        self.prefix = prefix
        self.stop = threading.Event()
        self.thread = threading.Thread(target=self._run, daemon=True)

    def start(self):
        self.thread.start()
        return self

    def _run(self):
        front = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        front.bind(('127.0.0.1', self.listen_port))
        front.settimeout(0.2)
        up = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        up.settimeout(0.2)
        client = None
        try:
            while not self.stop.is_set():
                try:
                    data, peer = front.recvfrom(4096)
                    client = peer
                    up.sendto(self.prefix + data, ('127.0.0.1', self.ac_port))
                except socket.timeout:
                    pass
                try:
                    back, _ = up.recvfrom(4096)
                except socket.timeout:
                    continue
                if client is not None and back.startswith(self.prefix):
                    front.sendto(back[len(self.prefix):], client)
        finally:
            front.close()
            up.close()


@unittest.skipUnless(GNUTLS, 'gnutls-cli is not installed')
class DtlsInteropTests(unittest.TestCase):
    def test_state_machine_and_wlan_push_over_dtls(self):
        ac_port = free_udp_port()
        proxy_port = free_udp_port()
        while proxy_port == ac_port:
            proxy_port = free_udp_port()

        ac = subprocess.Popen(
            [sys.executable, '-m', 'openac_research.ac',
             '--bind', '127.0.0.1', '--port', str(ac_port),
             '--ssid', 'lab', '--psk', '12345678', '--vlan', '100',
             '--seconds', '40'],
            cwd=str(ROOT), stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
        proxy = CapwapDtlsProxy(proxy_port, ac_port).start()
        log = ''
        try:
            time.sleep(1.0)
            requests = b''.join([
                capwap.encode_control(capwap.MSG_JOIN_REQUEST, 1),
                capwap.encode_control(capwap.MSG_CONFIG_STATUS_REQUEST, 2),
                capwap.encode_control(capwap.MSG_CHANGE_STATE_REQUEST, 3)])
            client = None
            rejected = []
            for priority in PRIORITY_CANDIDATES:
                candidate = subprocess.run(
                    [GNUTLS, '--udp', '-p', str(proxy_port), '--insecure',
                     '--priority', priority, '127.0.0.1'],
                    input=requests, capture_output=True, timeout=40)
                if b'Error in priorities' in candidate.stderr:
                    rejected.append('%s -> %s'
                                    % (priority, candidate.stderr.decode('utf-8', 'replace').strip()))
                    continue
                client = candidate
                break
            if client is None:
                self.skipTest('this gnutls-cli cannot negotiate DTLS 1.0: %s'
                              % '; '.join(rejected))
            missing = [
                name for msg_type, name in (
                    (capwap.MSG_JOIN_RESPONSE, 'Join Response'),
                    (capwap.MSG_CONFIG_STATUS_RESPONSE, 'Configuration Status Response'),
                    (capwap.MSG_CHANGE_STATE_RESPONSE, 'Change State Event Response'),
                    (capwap.MSG_CONFIG_UPDATE_REQUEST, 'Configuration Update Request'))
                if msg_type.to_bytes(4, 'big') not in client.stdout]
            self.assertEqual(missing, [], (
                'messages missing from the DTLS stream\n'
                'gnutls-cli exit=%r\nstdout:\n%s\nstderr:\n%s'
                % (client.returncode, client.stdout.decode('utf-8', 'replace'),
                   client.stderr.decode('utf-8', 'replace'))))
        finally:
            proxy.stop.set()
            ac.terminate()
            try:
                log, _ = ac.communicate(timeout=15)
            except subprocess.TimeoutExpired:
                ac.kill()
                log, _ = ac.communicate()

        events = [json.loads(line) for line in log.splitlines() if line.startswith('{')]
        self.assertTrue(any(event.get('wlan_pushed') for event in events),
                        'the AC never pushed the WLAN: %r' % events[-3:])


if __name__ == '__main__':
    unittest.main(verbosity=2)
