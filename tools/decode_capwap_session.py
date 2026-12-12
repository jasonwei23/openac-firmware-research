"""Decrypt a captured AC<->AP CAPWAP session with the AC firmware key.

The vendor AC answers every AP with an RSA key exchange (TLS_RSA_WITH_AES_256_CBC_SHA
inside DTLS 1.0) and signs it with the certificate whose private key ships in the
firmware image. That key is enough to unwrap the ClientKeyExchange and replay the
whole conversation offline: the Join exchange and the private configuration
updates are otherwise opaque in a capture.

Lab tool, not part of the AC: it needs scapy for pcap access. Reading the capture
in either direction yields the AC's messages as `(type, id, bytes)` triples, which
`--templates` writes as JSON so a stand-in controller can answer with the vendor's
own framing.

    python tools/decode_capwap_session.py ac.pcap --private-key vendor_key.pem
"""
import argparse
import json
import pathlib
import struct
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from openac_research import capwap, crypto, dtls
from openac_research.aes import Aes

# Inside the DTLS plaintext the vendor keeps a CAPWAP header whose payload type
# byte differs per direction: the AC writes 0x00 (clear), the AP writes 0x01
# (DTLS). The control message that follows is the same in both cases.
INNER_HEADER = 8
CAPWAP_HEADER = 8
CONTROL_HEADER = 8


def load_key(path):
    blocks = crypto.pem_blocks(pathlib.Path(path).read_bytes())
    for label, payload in blocks.items():
        if 'PRIVATE' in label.upper():
            return crypto.RsaKey.from_private_der(payload)
    raise SystemExit('no private key in %s' % path)


def datagrams(path):
    """Yield (source, destination, source_port, payload) for every CAPWAP datagram."""
    from scapy.all import IP, UDP, Raw, rdpcap
    for packet in rdpcap(str(path)):
        if IP not in packet or UDP not in packet or Raw not in packet:
            continue
        udp = packet[UDP]
        if capwap.CONTROL_PORT not in (udp.sport, udp.dport):
            continue
        yield packet[IP].src, packet[IP].dst, udp.sport, bytes(packet[Raw].load)


def records(payload):
    """Split one CAPWAP datagram into the DTLS records it carries."""
    if not payload or payload[0] != capwap.TYPE_DTLS:
        return []
    body, found = payload[len(capwap.DTLS_HEADER):], []
    while len(body) >= 13:
        length = int.from_bytes(body[11:13], 'big')
        found.append(body[:13 + length])
        body = body[13 + length:]
    return found


class Session:
    """One AP's DTLS session: handshake state, keys and decrypted plaintexts."""

    def __init__(self, key, ap):
        self.key = key
        self.ap = ap
        self.client_random = self.server_random = self.master = self.suite = None
        self.handshake = {'client': b'', 'server': b''}
        self.ciphers = {}
        self.plaintexts = []

    def feed(self, source, payload):
        for record in records(payload):
            content_type, _version, epoch, sequence, fragment = dtls.decode_record(record)
            side = 'client' if source == self.ap else 'server'
            if content_type == dtls.CONTENT_HANDSHAKE and epoch == 0:
                self._handshake(side, fragment)
            elif epoch and self.master and content_type == dtls.CONTENT_APPLICATION:
                opened = self._open(side, content_type, epoch, sequence, fragment)
                if opened is not None:
                    plain, actual = opened
                    self.plaintexts.append((actual, sequence, plain))

    def _handshake(self, side, fragment):
        buffer = self.handshake[side] + fragment
        while len(buffer) >= 12:
            length = int.from_bytes(buffer[9:12], 'big')
            if length == 0xffffff or len(buffer) < 12 + length:
                break
            message = dtls.decode_handshake(buffer[:12 + length])
            buffer = buffer[12 + length:]
            self._message(side, message)
        self.handshake[side] = buffer

    def _message(self, side, message):
        kind = message['type']
        if kind == dtls.HANDSHAKE_CLIENT_HELLO:
            body = message['body']
            if len(body) < 40:
                return
            hello = dtls.parse_client_hello(body)
            if hello['cipher_suites']:
                self.client_random = hello['random']
                self.suite = [s for s in hello['cipher_suites'] if s in dtls.CIPHER_SUITES][0]
        elif kind == dtls.HANDSHAKE_SERVER_HELLO:
            body = message['body']
            self.server_random = body[2:34]
            session_length = body[34]
            self.suite = int.from_bytes(body[35 + session_length:37 + session_length], 'big')
        elif kind == dtls.HANDSHAKE_CLIENT_KEY_EXCHANGE and self.suite is not None:
            premaster = self.key.decrypt_pkcs1_v15(message['body'][2:])
            self.master = dtls.prf(dtls.VERSION, premaster, b'master secret',
                                   self.client_random + self.server_random, 48)

    def _open(self, side, content_type, epoch, sequence, fragment):
        '''Decrypt one record, returning (plaintext, direction) or None.

        The direction is decided by which key authenticates the record, not by
        who sent the datagram: the capture shows the AP writing with the client
        key, and trusting the socket direction instead silently dropped every
        AP-to-AC message.
        '''
        if not self.ciphers:
            size = dtls.CIPHER_SUITES[self.suite]['key_bytes']
            block = dtls.prf(dtls.VERSION, self.master, b'key expansion',
                             self.server_random + self.client_random,
                             2 * dtls.MAC_SIZE + 2 * size)
            self.ciphers['client'] = dtls.CipherState(
                Aes(block[2 * dtls.MAC_SIZE:2 * dtls.MAC_SIZE + size]), block[:dtls.MAC_SIZE])
            self.ciphers['server'] = dtls.CipherState(
                Aes(block[2 * dtls.MAC_SIZE + size:]), block[dtls.MAC_SIZE:2 * dtls.MAC_SIZE])
        for candidate in (side, 'server' if side == 'client' else 'client'):
            try:
                return self.ciphers[candidate].open(content_type, epoch, sequence, fragment), candidate
            except ValueError:
                continue
        return None

    def messages(self):
        """Yield (direction, type, id, raw message) from the decrypted stream.

        A CAPWAP message may span DTLS records, so the plaintexts are joined per
        direction before the declared element length is used to cut them apart.
        A record the capture lost or delivered twice breaks the cut: the scan
        then steps one byte and looks for the next plausible header, so the
        messages after the break still come out.
        """
        for side, plain in self._streams():
            at = 0
            while at + INNER_HEADER + CONTROL_HEADER <= len(plain):
                cut = self._cut(plain, at)
                if cut is None:
                    at += 1
                    continue
                msg_type, message_id, size = cut
                yield ('AP->AC' if side == 'client' else 'AC->AP',
                       msg_type, message_id, plain[at:at + size])
                at += size

    @staticmethod
    def _cut(plain, at):
        """The message at `at`, or None when there is no header there."""
        start = at + INNER_HEADER
        if plain[at] >> 4 != capwap.VERSION:
            return None
        if (plain[at + 1] >> 3) * 4 != INNER_HEADER:
            return None
        msg_type, message_id, declared, _flags = struct.unpack_from(
            '!IBHB', plain, start)
        if msg_type not in capwap.MESSAGE_NAMES:
            return None
        size = CAPWAP_HEADER + CONTROL_HEADER + max(declared - capwap.VENDOR_LENGTH_SKEW, 0)
        if size < CAPWAP_HEADER + CONTROL_HEADER or at + size > len(plain):
            return None
        return msg_type, message_id, size

    def _streams(self):
        joined = {'client': b'', 'server': b''}
        for side, _sequence, plain in self.plaintexts:
            joined[side] += plain
        return joined.items()


def describe(raw, msg_type):
    message = capwap.decode_control(capwap.as_control(raw), strict=False)
    names = ', '.join('%d/%d' % (kind, len(value)) for kind, value in message['elements'])
    results = [int.from_bytes(value, 'big') for kind, value in message['elements']
               if kind == 33 and len(value) == 4]
    suffix = '' if not results else ' result=%d' % results[0]
    return '%s id=%d %d bytes%s elements=[%s]' % (
        capwap.MESSAGE_NAMES.get(msg_type, 'type %d' % msg_type),
        message['sequence'], len(raw), suffix, names)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument('capture')
    parser.add_argument('--private-key', required=True,
                        help='PEM private key from the AC firmware (/etc/privkey.pem)')
    parser.add_argument('--templates',
                        help='write the AC->AP messages as JSON for a stand-in controller')
    args = parser.parse_args(argv)
    key = load_key(args.private_key)
    sessions = {}
    for source, _destination, source_port, payload in datagrams(args.capture):
        ap = source if source_port != capwap.CONTROL_PORT else _destination
        session = sessions.setdefault(ap, Session(key, ap))
        session.feed(source, payload)
    templates = {}
    for ap, session in sorted(sessions.items()):
        messages = list(session.messages())
        print('=== %s: %d control messages' % (ap, len(messages)))
        for direction, msg_type, message_id, raw in messages:
            try:
                text = describe(raw, msg_type)
            except ValueError as error:
                text = 'type %d id=%d %d bytes, undecodable: %s' % (
                    msg_type, message_id, len(raw), error)
            print('%-6s %s' % (direction, text))
            if direction == 'AC->AP':
                templates.setdefault(ap, []).append(
                    dict(type=msg_type, id=message_id, hex=raw.hex()))
    if args.templates:
        pathlib.Path(args.templates).write_text(json.dumps(templates, indent=1) + '\n')
        print('wrote %s' % args.templates)
    return 0


if __name__ == '__main__':
    sys.exit(main())
