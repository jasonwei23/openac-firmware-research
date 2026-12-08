import base64
import struct
import unittest

from openac_research import aes, capwap, crypto, dtls

# FIPS-197 appendix C: one plaintext, three key lengths.
FIPS_PLAINTEXT = bytes.fromhex('00112233445566778899aabbccddeeff')
FIPS_VECTORS = [
    ('000102030405060708090a0b0c0d0e0f', '69c4e0d86a7b0430d8cdb78070b4c55a'),
    ('000102030405060708090a0b0c0d0e0f1011121314151617', 'dda97ca4864cdfe06eaf70a0ec0d7191'),
    ('000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f',
     '8ea2b7ca516745bfeafc49904b496089'),
]

# NIST SP 800-38A F.2.1 CBC-AES128.Encrypt, first two blocks.
CBC_KEY = bytes.fromhex('2b7e151628aed2a6abf7158809cf4f3c')
CBC_IV = bytes.fromhex('000102030405060708090a0b0c0d0e0f')
CBC_PLAIN = bytes.fromhex('6bc1bee22e409f96e93d7e117393172a'
                          'ae2d8a571e03ac9c9eb76fac45af8e51')
CBC_CIPHER = bytes.fromhex('7649abac8119b246cee98e9b12e9197d'
                           '5086cb9b507219ee95db113a917678b2')


def client_hello_record(cookie=b'', message_seq=0):
    body = (b'\xfe\xff' + bytes(32) + b'\x00'
            + bytes([len(cookie)]) + cookie
            + b'\x00\x02\x00\x2f' + b'\x01\x00')
    message = dtls.encode_handshake(dtls.HANDSHAKE_CLIENT_HELLO, message_seq, body)
    return dtls.encode_record(dtls.CONTENT_HANDSHAKE, 0, 0, message)


def open_handshake(server):
    """Run the cookie exchange and return the server's own flight records."""
    verify = dtls.decode_handshake(dtls.decode_record(server.feed(client_hello_record())[0])[4])
    cookie = verify['body'][3:]
    return server.feed(client_hello_record(cookie=cookie, message_seq=1))


class AesTests(unittest.TestCase):
    def test_fips_197_vectors(self):
        for key_hex, expected in FIPS_VECTORS:
            cipher = aes.Aes(bytes.fromhex(key_hex))
            with self.subTest(bits=len(key_hex) * 4):
                self.assertEqual(cipher.encrypt_block(FIPS_PLAINTEXT).hex(), expected)
                self.assertEqual(cipher.decrypt_block(bytes.fromhex(expected)), FIPS_PLAINTEXT)

    def test_nist_cbc_vector_and_roundtrip(self):
        cipher = aes.Aes(CBC_KEY)
        self.assertEqual(aes.cbc_encrypt(cipher, CBC_IV, CBC_PLAIN), CBC_CIPHER)
        self.assertEqual(aes.cbc_decrypt(cipher, CBC_IV, CBC_CIPHER), CBC_PLAIN)

    def test_rejects_bad_key_and_block_sizes(self):
        for key in (b'', b'\x00' * 15, b'\x00' * 17, b'\x00' * 33):
            with self.subTest(key=len(key)), self.assertRaises(ValueError):
                aes.Aes(key)
        with self.assertRaises(ValueError):
            aes.Aes(b'\x00' * 16).encrypt_block(b'\x00' * 15)
        with self.assertRaises(ValueError):
            aes.cbc_encrypt(aes.Aes(b'\x00' * 16), CBC_IV, b'\x00' * 15)
        with self.assertRaises(ValueError):
            aes.cbc_encrypt(aes.Aes(b'\x00' * 16), b'\x00' * 15, CBC_PLAIN)


class PrfTests(unittest.TestCase):
    def test_length_and_determinism(self):
        secret, seed = b'\x0b' * 48, b'seed-material'
        first = crypto.prf10(secret, b'master secret', seed, 48)
        self.assertEqual(len(first), 48)
        self.assertEqual(first, crypto.prf10(secret, b'master secret', seed, 48))
        self.assertNotEqual(first, crypto.prf10(secret, b'key expansion', seed, 48))
        self.assertEqual(crypto.prf10(secret, b'x', seed, 200)[:48], first[:48][:0] + crypto.prf10(secret, b'x', seed, 48))

    def test_label_changes_output(self):
        secret = b'\x11' * 32
        self.assertNotEqual(crypto.prf10(secret, b'client finished', b'a', 12),
                            crypto.prf10(secret, b'server finished', b'a', 12))


class RsaTests(unittest.TestCase):
    def test_private_der_roundtrip_and_small_key_use(self):
        key = crypto.RsaKey.generate(512)
        restored = crypto.RsaKey.from_private_der(key.private_der())
        self.assertEqual((restored.n, restored.e, restored.d), (key.n, key.e, key.d))
        signature = key.sign_sha256(b'payload')
        self.assertEqual(len(signature), key.size_bytes)
        recovered = pow(int.from_bytes(signature, 'big'), key.e, key.n)
        self.assertEqual(recovered.to_bytes(key.size_bytes, 'big')[0:2], b'\x00\x01')

    def test_self_signed_certificate_is_a_der_sequence(self):
        key = crypto.RsaKey.generate(512)
        certificate = crypto.self_signed_certificate(key, 'openac')
        self.assertEqual(certificate[0], 0x30)
        self.assertIn(key.public_der(), certificate)
        self.assertTrue(certificate.startswith(b'\x30\x82'))


class RecordCodecTests(unittest.TestCase):
    def test_record_header_layout(self):
        record = dtls.encode_record(dtls.CONTENT_HANDSHAKE, 1, 0x0102030405, b'body')
        self.assertEqual(record[:13].hex(),
                         '16' 'feff' '0001' '000102030405' '0004')
        self.assertEqual(dtls.decode_record(record),
                         (dtls.CONTENT_HANDSHAKE, b'\xfe\xff', 1, 0x0102030405, b'body'))

    def test_truncated_record_rejected(self):
        record = dtls.encode_record(dtls.CONTENT_HANDSHAKE, 0, 0, b'longer body')
        for length in range(len(record)):
            with self.subTest(length=length), self.assertRaises(ValueError):
                dtls.decode_record(record[:length])

    def test_handshake_message_uses_the_dtls_header(self):
        message = dtls.encode_handshake(dtls.HANDSHAKE_SERVER_HELLO, 2, b'\xaa\xbb')
        self.assertEqual(message.hex(), '02' '000002' '0002' '000000' '000002' 'aabb')
        parsed = dtls.decode_handshake(message)
        self.assertEqual((parsed['type'], parsed['message_seq'], parsed['body']),
                         (dtls.HANDSHAKE_SERVER_HELLO, 2, b'\xaa\xbb'))
        self.assertEqual(parsed['raw'], message)

    def test_fragmented_handshake_is_rejected_not_reassembled(self):
        message = bytearray(dtls.encode_handshake(dtls.HANDSHAKE_CERTIFICATE, 0, b'x' * 8))
        message[6:9] = (4).to_bytes(3, 'big')
        message[9:12] = (4).to_bytes(3, 'big')
        with self.assertRaises(ValueError):
            dtls.decode_handshake(bytes(message))


class ClientHelloTests(unittest.TestCase):
    def hello(self, version=b'\xfe\xff', suites=(0x002f,), cookie=b'', session=b'\x00'):
        body = version + bytes(range(32))
        body += bytes([len(session)]) + session if len(session) > 1 else b'\x00'
        body += bytes([len(cookie)]) + cookie
        body += len(suites).to_bytes(2, 'big') * 0 + (2 * len(suites)).to_bytes(2, 'big')
        body += b''.join(s.to_bytes(2, 'big') for s in suites)
        body += b'\x01\x00'
        return body

    def test_parse_picks_random_and_suites(self):
        parsed = dtls.parse_client_hello(self.hello(suites=(0x002f, 0x0035)))
        self.assertEqual(parsed['version'], b'\xfe\xff')
        self.assertEqual(parsed['random'], bytes(range(32)))
        self.assertEqual(parsed['cipher_suites'], [0x002f, 0x0035])

    def test_client_hello_extensions_are_parsed_and_bounded(self):
        body = self.hello(suites=(0x002f,))
        extension = struct.pack('!HH', 0x000b, 3) + b'\x01\x00\x00'
        parsed = dtls.parse_client_hello(body + struct.pack('!H', len(extension)) + extension)
        self.assertEqual(parsed['extensions'], [(0x000b, b'\x01\x00\x00')])
        self.assertEqual(dtls.parse_client_hello(body)['extensions'], [])
        with self.assertRaises(ValueError):
            dtls.parse_client_hello(body + struct.pack('!H', 40) + extension)

    def test_server_flight_follows_the_cookie_exchange(self):
        # The vendor AC answers the first ClientHello with a HelloVerifyRequest
        # (message 0) and only then sends ServerHello, Certificate and
        # ServerHelloDone as 1, 2 and 3; the ServerHello carries a 32-byte
        # session id. This is the captured GnuTLS order.
        key = crypto.RsaKey.generate(512)
        server = dtls.DtlsServer(key, 'x', server_random=b'\x00' * 32)
        first = server.feed(client_hello_record())
        verify = dtls.decode_handshake(dtls.decode_record(first[0])[4])
        self.assertEqual(verify['type'], dtls.HANDSHAKE_HELLO_VERIFY_REQUEST)
        self.assertEqual(verify['message_seq'], 0)
        cookie = verify['body'][3:]
        self.assertEqual(len(cookie), 16)
        # A retransmitted ClientHello is answered with the same cookie.
        again = dtls.decode_handshake(dtls.decode_record(server.feed(client_hello_record())[0])[4])
        self.assertEqual(again['body'][3:], cookie)
        records = server.feed(client_hello_record(cookie=cookie, message_seq=1))
        sequence = [dtls.decode_handshake(dtls.decode_record(r)[4])['message_seq']
                    for r in records]
        self.assertEqual(sequence, [1, 2, 3])
        server_hello = dtls.decode_handshake(dtls.decode_record(records[0])[4])['body']
        self.assertEqual(server_hello[0:2], b'\xfe\xff')
        self.assertEqual(server_hello[34], 32)
        wrong = dtls.DtlsServer(key)
        self.assertEqual(wrong.feed(client_hello_record(cookie=b'\x00' * 16)), [])
        self.assertEqual(wrong.state, wrong.STATE_FAILED)

    def test_cipher_suite_matches_the_vendor_choice(self):
        # The AP offers 0039 0033 0035 002f 0005 0004 000a and a real AC100
        # selects 0035 (AES-256), so a server without a fixed suite must do the
        # same rather than settling on the 002f it happens to list first.
        key = crypto.RsaKey.generate(512)
        server = dtls.DtlsServer(key, 'x', server_random=b'\x00' * 32)
        verify = dtls.decode_handshake(dtls.decode_record(server.feed(client_hello_record())[0])[4])
        records = server.feed(client_hello_record(cookie=verify['body'][3:], message_seq=1))
        body = dtls.decode_handshake(dtls.decode_record(records[0])[4])['body']
        self.assertEqual(body[34], 32)
        self.assertEqual(struct.unpack('!H', body[67:69])[0],
                         dtls.TLS_RSA_WITH_AES_128_CBC_SHA)

        ap = dtls.encode_handshake(dtls.HANDSHAKE_CLIENT_HELLO, 0,
                                   b'\xfe\xff' + bytes(32) + b'\x00' + b'\x00'
                                   + b'\x00\x0e' + bytes.fromhex('003900330035002f00050004000a')
                                   + b'\x01\x00')
        server = dtls.DtlsServer(key, 'x', server_random=b'\x00' * 32)
        verify = dtls.decode_handshake(
            dtls.decode_record(server.feed(dtls.encode_record(dtls.CONTENT_HANDSHAKE, 0, 0, ap))[0])[4])
        ap = dtls.encode_handshake(dtls.HANDSHAKE_CLIENT_HELLO, 1,
                                   b'\xfe\xff' + bytes(32) + b'\x00'
                                   + bytes([len(verify['body'][3:])]) + verify['body'][3:]
                                   + b'\x00\x0e' + bytes.fromhex('003900330035002f00050004000a')
                                   + b'\x01\x00')
        records = server.feed(dtls.encode_record(dtls.CONTENT_HANDSHAKE, 0, 1, ap))
        body = dtls.decode_handshake(dtls.decode_record(records[0])[4])['body']
        self.assertEqual(struct.unpack('!H', body[67:69])[0],
                         dtls.TLS_RSA_WITH_AES_256_CBC_SHA)

    def test_short_hello_rejected(self):
        with self.assertRaises(ValueError):
            dtls.parse_client_hello(b'\xfe\xff' + bytes(10))


class FinishedTests(unittest.TestCase):
    def test_verify_data_is_twelve_bytes_and_label_sensitive(self):
        digests = (bytes(16), bytes(20))
        client = dtls.finished_verify_data(b'\x01' * 48, b'client finished', digests)
        server = dtls.finished_verify_data(b'\x01' * 48, b'server finished', digests)
        self.assertEqual(len(client), 12)
        self.assertNotEqual(client, server)


class MacLayoutTests(unittest.TestCase):
    """The MAC input order that cost a full debugging cycle to find."""

    def test_header_is_epoch_then_sequence_then_type_then_version(self):
        # epoch 1, seq 0, type 22 (handshake), version feff.
        self.assertEqual(dtls.mac_header(1, 0, dtls.CONTENT_HANDSHAKE).hex(),
                         '0001' '000000000000' '16' 'feff')
        self.assertEqual(dtls.mac_header(0, 0x0102030405, 23, b'\xfe\xfd').hex(),
                         '0000' '000102030405' '17' 'fefd')

    def test_known_record_mac_vector(self):
        # Independent vector: fixed key, fixed IV, so the whole record is pinned.
        state = dtls.CipherState(aes.Aes(bytes(range(16))), bytes(range(20)))
        sealed = state.seal(dtls.CONTENT_APPLICATION, 1, 0, b'abc', b'\xfe\xff',
                            iv=bytes(range(16, 32)))
        self.assertEqual(sealed.hex(),
                         '101112131415161718191a1b1c1d1e1f'
                         'd01656d4487ea57cf5b1d40a23e10c57d76b1618d94a9ce5cf7476a5d5744e0c')
        self.assertEqual(state.open(dtls.CONTENT_APPLICATION, 1, 0, sealed, b'\xfe\xff'), b'abc')


class CipherStateTests(unittest.TestCase):
    def test_seal_and_open_roundtrip(self):
        state = dtls.CipherState(aes.Aes(b'\x07' * 16), b'\x09' * 20)
        sealed = state.seal(dtls.CONTENT_APPLICATION, 1, 5, b'capwap-payload')
        self.assertEqual(state.open(dtls.CONTENT_APPLICATION, 1, 5, sealed), b'capwap-payload')

    def test_tampered_record_fails_the_mac(self):
        state = dtls.CipherState(aes.Aes(b'\x07' * 16), b'\x09' * 20)
        sealed = bytearray(state.seal(dtls.CONTENT_APPLICATION, 1, 5, b'capwap-payload'))
        sealed[-1] ^= 0xff
        with self.assertRaises(ValueError):
            state.open(dtls.CONTENT_APPLICATION, 1, 5, bytes(sealed))

    def test_sequence_number_participates_in_the_mac(self):
        state = dtls.CipherState(aes.Aes(b'\x07' * 16), b'\x09' * 20)
        sealed = state.seal(dtls.CONTENT_APPLICATION, 1, 5, b'data')
        with self.assertRaises(ValueError):
            state.open(dtls.CONTENT_APPLICATION, 1, 6, sealed)


class IdentityTests(unittest.TestCase):
    """PEM loading, for presenting a recorded vendor DTLS identity."""

    def test_pem_blocks_are_split_and_validated(self):
        key = crypto.RsaKey.generate(512)
        der = key.private_der()
        pem = ('-----BEGIN RSA PRIVATE KEY-----\n' + base64.encodebytes(der).decode()
               + '-----END RSA PRIVATE KEY-----\n'
               + '-----BEGIN CERTIFICATE-----\n' + base64.encodebytes(b'\x30\x03\x02\x01\x01').decode()
               + '-----END CERTIFICATE-----\n')
        blocks = crypto.pem_blocks(pem.encode())
        self.assertEqual(blocks['RSA PRIVATE KEY'], der)
        self.assertEqual(blocks['CERTIFICATE'], b'\x30\x03\x02\x01\x01')
        with self.assertRaises(ValueError):
            crypto.pem_blocks(b'-----BEGIN X-----\n!!!!\n-----END X-----\n')
        with self.assertRaises(ValueError):
            crypto.pem_blocks(b'-----BEGIN X-----\nAAAA\n')

    def test_server_carries_the_supplied_certificate(self):
        key = crypto.RsaKey.generate(512)
        certificate = b'\x30\x03\x02\x01\x07'
        server = dtls.DtlsServer(key, 'x', certificate=certificate, server_random=b'\x00' * 32)
        records = open_handshake(server)
        self.assertEqual(len(records), 3)
        self.assertIn(certificate, dtls.decode_record(records[1])[4])
        with self.assertRaises(ValueError):
            dtls.DtlsServer(key, certificate=b'')


if __name__ == '__main__':
    unittest.main()
