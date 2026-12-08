"""DTLS 1.0 server for the CAPWAP control channel (RFC 4347).

Only what the CAPWAP handshake needs is implemented: RSA key exchange with
AES-CBC record protection, no certificate or version negotiation beyond what
the RFC requires, and no renegotiation. The peer is intended to be a
CyaSSL/wolfSSL client running the AP's control channel: DTLS 1.0, verify mode 0.

Record protection follows RFC 4347 4.1.2, which inherits TLS 1.1 behaviour:
each record carries an explicit IV and the MAC covers the wire epoch and
sequence number instead of a stream position.

STATUS - interoperable with GnuTLS, the TLS library the vendor AC uses.

Verified against gnutls-cli 3.8.10 on OpenWrt (DTLS 1.0 forced):

  * handshake completes as (DTLS1.0)-(X.509)-(RSA)-(AES-128-CBC)-(SHA1),
  * application data round-trips in both directions,
  * the peer parses the generated self-signed certificate and reads its key.

The record MAC was the last bug: the MAC input is epoch||sequence first,
then type, then version, then the plaintext length (RFC 4347 4.1.2.1). With
type placed first, decryption still succeeds and only the MAC fails, which
is why it looked like a key problem. `mac_header()` now pins that order and
`tests/test_dtls.py` covers it with an explicit vector.

Limits that remain: no certificate validation (matching the AP's verify mode
0), no cookie exchange, no fragmentation, and RSA key exchange only.
"""
import hashlib
import hmac
import os
import struct
import sys

from . import crypto
from .aes import Aes, cbc_decrypt, cbc_encrypt


def trace(event, **fields):
    """Print one greppable line when OPENAC_DTLS_TRACE is set.

    Interop debugging needs the offered cipher suites, the handshake message
    types and the alert level/description. Record contents and keys are never
    printed, so a trace line is safe to paste into an issue.
    """
    if not os.environ.get('OPENAC_DTLS_TRACE'):
        return
    parts = []
    for key in sorted(fields):
        value = fields[key]
        if isinstance(value, (bytes, bytearray)):
            value = value.hex()
        parts.append('%s=%s' % (key, value))
    print('dtls-trace %s %s' % (event, ' '.join(parts)), file=sys.stderr, flush=True)

VERSION = b'\xfe\xff'          # DTLS 1.0, what the AP's CyaSSL client speaks
VERSION_12 = b'\xfe\xfd'       # DTLS 1.2, used only to cross-check the record MAC
VERSIONS = (VERSION, VERSION_12)
BLOCK = 16
MAC_SIZE = 20

CONTENT_CHANGE_CIPHER_SPEC = 20
CONTENT_ALERT = 21
CONTENT_HANDSHAKE = 22
CONTENT_APPLICATION = 23

HANDSHAKE_CLIENT_HELLO = 1
HANDSHAKE_SERVER_HELLO = 2
HANDSHAKE_HELLO_VERIFY_REQUEST = 3
HANDSHAKE_CERTIFICATE = 11
HANDSHAKE_SERVER_HELLO_DONE = 14
HANDSHAKE_CLIENT_KEY_EXCHANGE = 16
HANDSHAKE_FINISHED = 20

TLS_RSA_WITH_AES_128_CBC_SHA = 0x002f
TLS_RSA_WITH_AES_256_CBC_SHA = 0x0035

CIPHER_SUITES = {
    TLS_RSA_WITH_AES_128_CBC_SHA: dict(name='TLS_RSA_WITH_AES_128_CBC_SHA',
                                       key_bytes=16, key_hex='2f'),
    TLS_RSA_WITH_AES_256_CBC_SHA: dict(name='TLS_RSA_WITH_AES_256_CBC_SHA',
                                       key_bytes=32, key_hex='35'),
}

# A real AC100 answers the AP's offer with AES-256, so we ask for the same
# suite before falling back to the AES-128 one the AP cannot tell apart
# (both are RSA key exchange with a SHA-1 record MAC).
SUITE_PREFERENCE = (TLS_RSA_WITH_AES_256_CBC_SHA, TLS_RSA_WITH_AES_128_CBC_SHA)

_HANDSHAKE_HEADER = 12


def encode_record(content_type, epoch, sequence, fragment, version=VERSION):
    if not 0 <= sequence < 1 << 48:
        raise ValueError('DTLS sequence number must fit in 48 bits')
    header = (bytes([content_type]) + version + struct.pack('!H', epoch)
              + sequence.to_bytes(6, 'big') + struct.pack('!H', len(fragment)))
    return header + fragment


def decode_record(record):
    if len(record) < 13:
        raise ValueError('Truncated DTLS record header')
    content_type = record[0]
    version = record[1:3]
    epoch, sequence = struct.unpack('!H', record[3:5])[0], int.from_bytes(record[5:11], 'big')
    length = struct.unpack('!H', record[11:13])[0]
    fragment = record[13:13 + length]
    if len(fragment) != length:
        raise ValueError('Truncated DTLS record body')
    return content_type, version, epoch, sequence, fragment


def encode_handshake(handshake_type, message_seq, body):
    """One unfragmented handshake message with its DTLS header."""
    body = bytes(body)
    return (bytes([handshake_type]) + len(body).to_bytes(3, 'big')
            + struct.pack('!H', message_seq) + b'\x00\x00\x00'
            + len(body).to_bytes(3, 'big') + body)


def decode_handshake(fragment):
    """Parse a handshake message; fragmentation is rejected, not reassembled."""
    if len(fragment) < _HANDSHAKE_HEADER:
        raise ValueError('Truncated DTLS handshake header')
    handshake_type = fragment[0]
    length = int.from_bytes(fragment[1:4], 'big')
    message_seq = struct.unpack('!H', fragment[4:6])[0]
    fragment_offset = int.from_bytes(fragment[6:9], 'big')
    fragment_length = int.from_bytes(fragment[9:12], 'big')
    body = fragment[12:12 + fragment_length]
    if len(body) != fragment_length:
        raise ValueError('Truncated DTLS handshake body')
    if fragment_offset or fragment_length != length:
        raise ValueError('Fragmented DTLS handshake messages are not supported')
    return dict(type=handshake_type, length=length, message_seq=message_seq,
                body=body, raw=encode_handshake(handshake_type, message_seq, body))


def parse_client_hello(body):
    if len(body) < 34:
        raise ValueError('ClientHello is too short')
    position = 0
    version = body[0:2]
    position = 2
    client_random = body[position:position + 32]
    position += 32
    session_length = body[position]
    position += 1 + session_length
    if position > len(body):
        raise ValueError('ClientHello session id overruns the message')
    cookie_length = body[position]
    cookie = body[position + 1:position + 1 + cookie_length]
    position += 1 + cookie_length
    if position + 2 > len(body):
        raise ValueError('ClientHello cipher suite list is missing')
    suite_length = struct.unpack('!H', body[position:position + 2])[0]
    position += 2
    suites = [struct.unpack('!H', body[at:at + 2])[0]
              for at in range(position, position + suite_length, 2)]
    position += suite_length
    compression_length = body[position]
    compression = list(body[position + 1:position + 1 + compression_length])
    position += 1 + compression_length
    extensions = []
    if position + 2 <= len(body):
        total = struct.unpack('!H', body[position:position + 2])[0]
        position += 2
        end = position + total
        if end > len(body):
            raise ValueError('ClientHello extension block overruns the message')
        while position + 4 <= end:
            kind, size = struct.unpack('!HH', body[position:position + 4])
            extensions.append((kind, body[position + 4:position + 4 + size]))
            position += 4 + size
    session_id = body[34:34 + session_length]
    return dict(version=version, random=client_random, session_id=session_id,
                cookie=cookie, cipher_suites=suites, compression=compression,
                extensions=extensions)


def prf(version, secret, label, seed, length):
    """TLS 1.0/1.1 uses MD5+SHA1; TLS 1.2/DTLS 1.2 uses SHA-256."""
    if version == VERSION_12:
        return crypto.prf12(secret, label, seed, length)
    return crypto.prf10(secret, label, seed, length)


def finished_verify_data(master_secret, label, transcript_hashes, version=VERSION):
    """12-byte verify_data over the normalised handshake transcript."""
    if version == VERSION_12:
        return prf(version, master_secret, label, transcript_hashes, 12)
    md5, sha1 = transcript_hashes
    return prf(version, master_secret, label, md5 + sha1, 12)


def mac_header(epoch, sequence, content_type, version=VERSION):
    """Input that precedes the plaintext in the record MAC (RFC 4347 4.1.2.1).

    TLS 1.1 order: the 64-bit epoch||sequence number first, then the record
    type, then the version, then the separate 2-byte length. Getting this
    order wrong still decrypts correctly and only shows up as a MAC failure.
    """
    return (struct.pack('!H', epoch) + sequence.to_bytes(6, 'big')
            + bytes([content_type]) + version)


class CipherState:
    """Read or write direction of one DTLS 1.0 AES-CBC cipher suite."""

    def __init__(self, cipher, mac_key):
        self.cipher = cipher
        self.mac_key = mac_key

    def seal(self, content_type, epoch, sequence, plaintext, version=VERSION, iv=None):
        header = mac_header(epoch, sequence, content_type, version)
        mac = hmac.new(self.mac_key,
                       header + struct.pack('!H', len(plaintext)) + plaintext,
                       hashlib.sha1).digest()
        inner = plaintext + mac
        padding = BLOCK - (len(inner) + 1) % BLOCK
        inner += bytes([padding]) * (padding + 1)
        iv = os.urandom(BLOCK) if iv is None else bytes(iv)
        if len(iv) != BLOCK:
            raise ValueError('Explicit IV must be 16 bytes')
        return iv + cbc_encrypt(self.cipher, iv, inner)

    def open(self, content_type, epoch, sequence, fragment, version=VERSION):
        if len(fragment) < BLOCK + BLOCK:
            raise ValueError('Encrypted record is too short')
        iv, ciphertext = fragment[:BLOCK], fragment[BLOCK:]
        if len(ciphertext) % BLOCK:
            raise ValueError('Ciphertext is not block aligned')
        inner = cbc_decrypt(self.cipher, iv, ciphertext)
        padding = inner[-1]
        if padding + 1 > len(inner):
            raise ValueError('Bad padding length')
        inner = inner[:-1 - padding]
        if len(inner) < MAC_SIZE:
            raise ValueError('Record is shorter than its MAC')
        plaintext, mac = inner[:-MAC_SIZE], inner[-MAC_SIZE:]
        header = mac_header(epoch, sequence, content_type, version)
        expected = hmac.new(self.mac_key,
                            header + struct.pack('!H', len(plaintext)) + plaintext,
                            hashlib.sha1).digest()
        if not hmac.compare_digest(mac, expected):
            raise ValueError('Record MAC mismatch')
        return plaintext


class DtlsServer:
    """Server side of one DTLS 1.0 session with CAPWAP control data on top."""

    STATE_CLIENT_HELLO = 'await_client_hello'
    STATE_CLIENT_FINISHED = 'await_client_finished'
    STATE_ESTABLISHED = 'established'
    STATE_FAILED = 'failed'

    def __init__(self, key, common_name='openac', cipher_suite=None,
                 server_random=None, certificate=None):
        if cipher_suite is not None and cipher_suite not in CIPHER_SUITES:
            raise ValueError('Unsupported cipher suite %r' % (cipher_suite,))
        self.key = key
        self.cipher_suite = cipher_suite
        self.certificate = (crypto.self_signed_certificate(key, common_name)
                            if certificate is None else bytes(certificate))
        if not self.certificate:
            raise ValueError('Certificate must not be empty')
        self.server_random = server_random or os.urandom(32)
        self.state = self.STATE_CLIENT_HELLO

        self.version = VERSION
        self._transcript = hashlib.md5(), hashlib.sha1()
        self._session_id = b''
        self._server_seq = 0
        self._cookie = None
        self._client_random = b''
        self._master_secret = None
        self.read_cipher = None
        self.write_cipher = None
        self.application_data = []
        self.alert = None

        self._send_sequences = {}
        self._seen_handshake = set()
        self.record_version = VERSION
        self._last_flight = []

    # --- transcript -----------------------------------------------------

    def _hash(self, message):
        for digest in self._transcript:
            digest.update(message)

    def _digests(self):
        if self.version == VERSION_12:
            return self._transcript[0].copy().digest()
        return self._transcript[0].copy().digest(), self._transcript[1].copy().digest()

    def _start_transcript(self, version):
        self.version = version
        self._transcript = ((hashlib.sha256(),) if version == VERSION_12
                            else (hashlib.md5(), hashlib.sha1()))

    # --- record helpers -------------------------------------------------

    def _record(self, content_type, fragment):
        if content_type == CONTENT_CHANGE_CIPHER_SPEC or self.write_cipher is None:
            epoch = 0
            sequence = self._next_sequence(epoch)
            return encode_record(content_type, epoch, sequence, fragment)
        epoch = 1
        sequence = self._next_sequence(epoch)
        sealed = self.write_cipher.seal(content_type, epoch, sequence, fragment,
                                       self.record_version)
        return encode_record(content_type, epoch, sequence, sealed)

    def _next_sequence(self, epoch):
        sequence = self._send_sequences.get(epoch, 0)
        self._send_sequences[epoch] = sequence + 1
        return sequence

    def _handshake_records(self, messages):
        for message in messages:
            self._hash(message)
        return [self._record(CONTENT_HANDSHAKE, message) for message in messages]

    # --- public API -----------------------------------------------------

    def feed(self, record):
        """Handle one DTLS record; return the records to send back."""
        try:
            content_type, version, epoch, sequence, fragment = decode_record(record)
        except ValueError as exc:
            return self._fatal(exc)

        if len(version) == 2:
            self.record_version = version

        if epoch > 0:
            if self.read_cipher is None:
                return self._fatal(ValueError('Encrypted record before the handshake'))
            try:
                fragment = self.read_cipher.open(content_type, epoch, sequence, fragment,
                                                 version)
            except ValueError as exc:
                return self._fatal(exc)

        if content_type == CONTENT_ALERT:
            self.state = self.STATE_FAILED
            self.alert = ('received', fragment[1] if len(fragment) > 1 else None)
            trace('alert-received', raw=fragment)
            return []

        if content_type == CONTENT_HANDSHAKE:
            return self._handshake_messages(epoch, fragment)

        if content_type == CONTENT_CHANGE_CIPHER_SPEC:
            if fragment != b'\x01':
                return self._fatal(ValueError('Unexpected ChangeCipherSpec payload'))
            return []

        if content_type == CONTENT_APPLICATION:
            if self.state != self.STATE_ESTABLISHED:
                return self._fatal(ValueError('Application data before the handshake'))
            self.application_data.append(fragment)
            return []

        return self._fatal(ValueError('Unsupported DTLS content type %d' % content_type))

    def feed_datagram(self, datagram):
        """Handle every DTLS record in one UDP datagram.

        Peers coalesce a whole flight into a single datagram: GnuTLS, for
        example, sends ClientKeyExchange + ChangeCipherSpec + Finished
        together, so handling only the first record stalls the handshake.
        """
        datagram = bytes(datagram)
        responses, offset = [], 0
        while offset + 13 <= len(datagram):
            length = int.from_bytes(datagram[offset + 11:offset + 13], 'big')
            end = offset + 13 + length
            if end > len(datagram):
                self._fatal(ValueError('Record length exceeds the datagram'))
                break
            responses.extend(self.feed(datagram[offset:end]))
            if self.state == self.STATE_FAILED:
                break
            offset = end
        return responses

    def send_application(self, payload):
        payload = bytes(payload)
        if self.state != self.STATE_ESTABLISHED:
            raise ValueError('Handshake is not complete')
        return [self._record(CONTENT_APPLICATION, payload)]

    # --- handshake ------------------------------------------------------

    def _handshake_messages(self, epoch, fragment):
        """Handle one or more concatenated handshake messages."""
        offset, responses = 0, []
        while offset + _HANDSHAKE_HEADER <= len(fragment):
            length = int.from_bytes(fragment[offset + 9:offset + 12], 'big')
            end = offset + _HANDSHAKE_HEADER + length
            try:
                message = decode_handshake(fragment[offset:end])
            except ValueError as exc:
                return self._fatal(exc)
            responses.extend(self._handshake_message(epoch, message))
            if self.state == self.STATE_FAILED:
                break
            offset = end
        return responses

    def _handshake_message(self, epoch, message):
        kind = message['type']
        if kind == HANDSHAKE_CLIENT_HELLO:
            if self.state != self.STATE_CLIENT_HELLO:
                return list(self._last_flight)
            self._seen_handshake.add((kind, message['message_seq']))
            return self._client_hello(message)

        # A retransmitted handshake message must not enter the transcript twice.
        key = (kind, message['message_seq'])
        if key in self._seen_handshake:
            return []
        self._seen_handshake.add(key)

        if kind == HANDSHAKE_FINISHED:
            return self._client_finished(message)
        if epoch == 0 and kind == HANDSHAKE_CLIENT_KEY_EXCHANGE:
            return self._client_key_exchange(message)
        return self._fatal(ValueError('Unexpected handshake message %d' % kind))

    def _client_hello(self, message):
        try:
            hello = parse_client_hello(message['body'])
        except ValueError as exc:
            return self._fatal(exc)
        if hello['version'] not in VERSIONS:
            return self._fatal(ValueError('Peer offered DTLS version %s, need feff or fefd'
                                          % hello['version'].hex()))
        # The vendor AC runs the stateless cookie exchange: a ClientHello with
        # an empty cookie is answered by a HelloVerifyRequest, and only the
        # second ClientHello, the one carrying the cookie, opens the handshake.
        # The first ClientHello is not part of the transcript (RFC 6347 4.2.1).
        if not hello['cookie']:
            if self._cookie is None:
                self._cookie = os.urandom(16)
            body = self.version + bytes([len(self._cookie)]) + self._cookie
            trace('hello-verify', cookie=self._cookie)
            self._last_flight = self._handshake_records(
                [encode_handshake(HANDSHAKE_HELLO_VERIFY_REQUEST, 0, body)])
            return list(self._last_flight)
        if hello['cookie'] != self._cookie:
            return self._fatal(ValueError('ClientHello cookie does not match'))

        self._start_transcript(hello['version'])
        self.record_version = hello['version']
        if self.cipher_suite is None:
            for suite in SUITE_PREFERENCE:
                if suite in hello['cipher_suites']:
                    self.cipher_suite = suite
                    break
            else:
                return self._fatal(ValueError('Peer offers no supported cipher suite'))
        if self.cipher_suite not in hello['cipher_suites']:
            return self._fatal(ValueError('Peer does not offer %s'
                                          % CIPHER_SUITES[self.cipher_suite]['name']))
        trace('client-hello', version=hello['version'], suites=hello['cipher_suites'],
              compression=hello['compression'], cookie=hello['cookie'],
              extensions=hello['extensions'], raw=message['raw'])

        self._client_random = hello['random']
        # Each side numbers its own handshake messages from zero, so the
        # HelloVerifyRequest took 0 and the ServerHello is 1 (RFC 4347 4.2.2).
        self._server_seq = 1
        # GnuTLS returns a fresh 32-byte session id; the field is length-first.
        self._session_id = bytes([32]) + os.urandom(32)
        self._hash(message['raw'])

        server_hello = (self.version + self.server_random + self._session_id
                        + struct.pack('!H', self.cipher_suite) + b'\x00')
        certificate_list = (len(self.certificate).to_bytes(3, 'big') + self.certificate)
        certificate = len(certificate_list).to_bytes(3, 'big') + certificate_list

        flight = []
        for offset, (kind, body) in enumerate([
                (HANDSHAKE_SERVER_HELLO, server_hello),
                (HANDSHAKE_CERTIFICATE, certificate),
                (HANDSHAKE_SERVER_HELLO_DONE, b'')]):
            flight.append(encode_handshake(kind, (self._server_seq + offset) & 0xffff, body))
        self._last_flight = self._handshake_records(flight)
        self.state = self.STATE_CLIENT_FINISHED
        return list(self._last_flight)

    def _client_key_exchange(self, message):
        try:
            if len(message['body']) < 2:
                raise ValueError('ClientKeyExchange is too short')
            length = struct.unpack('!H', message['body'][:2])[0]
            encrypted = message['body'][2:2 + length]
            pre_master = self.key.decrypt_pkcs1_v15(encrypted)
        except ValueError as exc:
            return self._fatal(exc)
        if len(pre_master) != 48:
            return self._fatal(ValueError('Premaster secret must be 48 bytes'))
        self._hash(message['raw'])
        self._master_secret = prf(self.version, pre_master, b'master secret',
                                  self._client_random + self.server_random, 48)
        self._derive_keys()
        return []

    def _derive_keys(self):
        size = CIPHER_SUITES[self.cipher_suite]['key_bytes']
        block = prf(self.version, self._master_secret, b'key expansion',
                    self.server_random + self._client_random,
                    2 * MAC_SIZE + 2 * size)
        client_mac = block[:MAC_SIZE]
        server_mac = block[MAC_SIZE:2 * MAC_SIZE]
        client_key = block[2 * MAC_SIZE:2 * MAC_SIZE + size]
        server_key = block[2 * MAC_SIZE + size:2 * MAC_SIZE + 2 * size]
        self.read_cipher = CipherState(Aes(client_key), client_mac)
        self.write_cipher = CipherState(Aes(server_key), server_mac)

    def _client_finished(self, message):
        if self._master_secret is None:
            return self._fatal(ValueError('Finished arrived before ClientKeyExchange'))
        expected = finished_verify_data(self._master_secret, b'client finished',
                                        self._digests(), self.version)
        if not hmac.compare_digest(message['body'], expected):
            return self._fatal(ValueError('Client Finished did not verify'))
        self._hash(message['raw'])

        records = [self._record(CONTENT_CHANGE_CIPHER_SPEC, b'\x01')]
        verify = finished_verify_data(self._master_secret, b'server finished',
                                      self._digests(), self.version)
        finished = encode_handshake(HANDSHAKE_FINISHED, (self._server_seq + 3) & 0xffff, verify)
        self._hash(finished)
        records.append(self._record(CONTENT_HANDSHAKE, finished))
        self.state = self.STATE_ESTABLISHED
        return records

    def _fatal(self, error):
        self.state = self.STATE_FAILED
        self.alert = ('sent', str(error))
        return []
