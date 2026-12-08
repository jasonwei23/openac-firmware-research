"""Cryptographic primitives needed by the DTLS 1.0 server.

Standard library only: hashlib/hmac provide SHA-1 and SHA-256, while the
TLS 1.0 PRF, RSA and the DER/X.509 subset are implemented here. This is
research tooling for a CAPWAP control channel, not a general crypto library.
"""
import base64
import binascii
import hashlib
import hmac
import secrets

# --- TLS 1.0 PRF (RFC 2246 5) ---------------------------------------------

def prf10(secret, label, seed, length):
    """TLS 1.0 PRF: P_MD5(S1, ...) XOR P_SHA1(S2, ...)."""
    secret, label, seed = bytes(secret), bytes(label), bytes(seed)
    half = (len(secret) + 1) // 2
    left, right = secret[:half], secret[len(secret) - half:]

    def p_hash(algorithm, key, data):
        out = b''
        block = hmac.new(key, data, algorithm).digest()
        while len(out) < length:
            out += hmac.new(key, block + data, algorithm).digest()
            block = hmac.new(key, block, algorithm).digest()
        return out

    md5 = p_hash(hashlib.md5, left, label + seed)
    sha1 = p_hash(hashlib.sha1, right, label + seed)
    return bytes(a ^ b for a, b in zip(md5, sha1))[:length]


def prf12(secret, label, seed, length):
    """TLS 1.2 PRF: P_SHA256 over label + seed."""
    secret, label, seed = bytes(secret), bytes(label), bytes(seed)
    out = b''
    block = hmac.new(secret, label + seed, hashlib.sha256).digest()
    while len(out) < length:
        out += hmac.new(secret, block + label + seed, hashlib.sha256).digest()
        block = hmac.new(secret, block, hashlib.sha256).digest()
    return out[:length]


# --- DER encoding ---------------------------------------------------------

def der_length(length):
    if length < 0x80:
        return bytes([length])
    raw = length.to_bytes((length.bit_length() + 7) // 8, 'big')
    return bytes([0x80 | len(raw)]) + raw


def der_tlv(tag, value):
    return bytes([tag]) + der_length(len(value)) + value


def der_sequence(*parts):
    return der_tlv(0x30, b''.join(parts))


def der_set(*parts):
    return der_tlv(0x31, b''.join(parts))


def der_integer(value):
    if value < 0:
        raise ValueError('Only non-negative DER integers are produced')
    raw = value.to_bytes(max(1, (value.bit_length() + 7) // 8), 'big')
    if raw[0] & 0x80:
        raw = b'\x00' + raw
    return der_tlv(0x02, raw)


def der_oid(dotted):
    parts = [int(part) for part in dotted.split('.')]
    body = bytes([40 * parts[0] + parts[1]])
    for part in parts[2:]:
        chunk = [part & 0x7f]
        part >>= 7
        while part:
            chunk.append((part & 0x7f) | 0x80)
            part >>= 7
        body += bytes(reversed(chunk))
    return der_tlv(0x06, body)


def der_null():
    return b'\x05\x00'


def der_bit_string(value, unused_bits=0):
    return der_tlv(0x03, bytes([unused_bits]) + bytes(value))


def der_utf8_string(text):
    return der_tlv(0x0c, text.encode('utf-8'))


def der_utc_time(text):
    return der_tlv(0x17, text.encode('ascii'))


def der_explicit(number, value):
    return der_tlv(0xa0 | number, value)


# --- RSA ------------------------------------------------------------------

SHA256_DIGEST_INFO = bytes.fromhex('3031300d060960864801650304020105000420')

_OID_RSA_ENCRYPTION = '1.2.840.113549.1.1.1'
_OID_SHA256_WITH_RSA = '1.2.840.113549.1.1.11'
_OID_COMMON_NAME = '2.5.4.3'


def _is_probable_prime(candidate, rounds=32):
    if candidate < 2:
        return False
    for small in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        if candidate % small == 0:
            return candidate == small
    d, s = candidate - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for _ in range(rounds):
        base = secrets.randbelow(candidate - 3) + 2
        x = pow(base, d, candidate)
        if x in (1, candidate - 1):
            continue
        for _ in range(s - 1):
            x = pow(x, 2, candidate)
            if x == candidate - 1:
                break
        else:
            return False
    return True


def _generate_prime(bits):
    while True:
        candidate = secrets.randbits(bits) | (1 << (bits - 1)) | 1
        if candidate % 65537 != 0 and _is_probable_prime(candidate):
            return candidate


class RsaKey:
    """An RSA key with the PKCS#1 v1.5 operations the handshake needs."""

    def __init__(self, n, e, d, p, q):
        self.n, self.e, self.d, self.p, self.q = n, e, d, p, q

    @classmethod
    def generate(cls, bits=2048):
        while True:
            half = bits // 2
            p = _generate_prime(half)
            q = _generate_prime(bits - half)
            if p == q:
                continue
            n = p * q
            if n.bit_length() != bits:
                continue
            phi = (p - 1) * (q - 1)
            e = 65537
            if phi % e == 0:
                continue
            return cls(n, e, pow(e, -1, phi), p, q)

    @property
    def size_bytes(self):
        return (self.n.bit_length() + 7) // 8

    def public_der(self):
        return der_sequence(der_integer(self.n), der_integer(self.e))

    def private_der(self):
        """PKCS#1 RSAPrivateKey, the shape OpenSSL calls RSA PRIVATE KEY."""
        return der_sequence(
            der_integer(0), der_integer(self.n), der_integer(self.e),
            der_integer(self.d), der_integer(self.p), der_integer(self.q),
            der_integer(self.d % (self.p - 1)), der_integer(self.d % (self.q - 1)),
            der_integer(pow(self.q, -1, self.p)))

    @classmethod
    def from_private_der(cls, raw):
        items = _parse_sequence(raw)
        values = [_der_to_int(item) for item in items]
        if len(values) < 6:
            raise ValueError('PKCS#1 private key needs at least six integers')
        _, n, e, d, p, q = values[:6]
        return cls(n, e, d, p, q)

    def decrypt_pkcs1_v15(self, ciphertext):
        """RSA decrypt with the PKCS#1 v1.5 block type 2 that TLS uses."""
        if len(ciphertext) != self.size_bytes:
            raise ValueError('Ciphertext is not a full RSA block')
        value = pow(int.from_bytes(ciphertext, 'big'), self.d, self.n)
        block = value.to_bytes(self.size_bytes, 'big')
        if block[0] != 0 or block[1] != 2:
            raise ValueError('Unexpected PKCS#1 v1.5 block type')
        separator = block.find(b'\x00', 2)
        if separator < 10:
            raise ValueError('PKCS#1 v1.5 padding is too short')
        return block[separator + 1:]

    def sign_sha256(self, message):
        digest = hashlib.sha256(message).digest()
        padding_length = self.size_bytes - 3 - len(SHA256_DIGEST_INFO) - len(digest)
        if padding_length < 8:
            raise ValueError('RSA key too small for a SHA-256 signature')
        block = b'\x00\x01' + b'\xff' * padding_length + b'\x00' + SHA256_DIGEST_INFO + digest
        return pow(int.from_bytes(block, 'big'), self.d, self.n).to_bytes(self.size_bytes, 'big')


def pem_blocks(raw):
    """Split PEM text into {label: DER} pairs; a repeated label keeps the first.

    Vendor images carry the CAPWAP identity as PEM files (`/etc/privkey.pem`,
    `/etc/cacert.pem` on the AC100), and an interop run has to present that
    identity unchanged, so the loader stays deliberately literal.
    """
    text = raw.decode('ascii', 'replace')
    blocks, position = {}, 0
    while True:
        begin = text.find('-----BEGIN ', position)
        if begin < 0:
            return blocks
        end_of_label = text.find('-----', begin + 11)
        if end_of_label < 0:
            raise ValueError('Unterminated PEM header')
        label = text[begin + 11:end_of_label].strip()
        marker = '-----END %s-----' % label
        end = text.find(marker, end_of_label)
        if end < 0:
            raise ValueError('PEM block %r has no end marker' % label)
        body = ''.join(text[end_of_label + 5:end].split())
        try:
            blocks.setdefault(label, base64.b64decode(body, validate=True))
        except (ValueError, binascii.Error):
            raise ValueError('PEM block %r is not valid base64' % label) from None
        position = end + len(marker)


def _parse_sequence(raw):
    """Split one DER SEQUENCE into its elements. Only definite lengths."""
    if raw[0] != 0x30:
        raise ValueError('Expected a DER SEQUENCE')
    length, offset = _parse_length(raw, 1)
    end = offset + length
    if end != len(raw):
        raise ValueError('DER length does not match the input')
    items, position = [], offset
    while position < end:
        tag = raw[position]
        item_length, body = _parse_length(raw, position + 1)
        items.append((tag, raw[body:body + item_length]))
        position = body + item_length
    return items


def _parse_length(raw, position):
    first = raw[position]
    if first < 0x80:
        return first, position + 1
    count = first & 0x7f
    if not 1 <= count <= 4:
        raise ValueError('Unsupported DER length encoding')
    return int.from_bytes(raw[position + 1:position + 1 + count], 'big'), position + 1 + count


def _der_to_int(item):
    tag, body = item
    if tag != 0x02:
        raise ValueError('Expected a DER INTEGER')
    return int.from_bytes(body, 'big')


def self_signed_certificate(key, common_name='openac', not_before='240101000000Z',
                            not_after='491231235959Z'):
    """Build a v3 self-signed certificate carrying `key`'s public half.

    The AP initialises its DTLS context with verify mode 0, so this identity is
    never validated; it only has to parse and carry the right public key.
    """
    name = der_sequence(der_set(der_sequence(der_oid(_OID_COMMON_NAME),
                                             der_utf8_string(common_name))))
    algorithm = der_sequence(der_oid(_OID_SHA256_WITH_RSA), der_null())
    subject_public_key = der_sequence(der_sequence(der_oid(_OID_RSA_ENCRYPTION), der_null()),
                                      der_bit_string(key.public_der()))
    tbs = der_sequence(
        der_explicit(0, der_integer(2)),
        der_integer(1),
        algorithm,
        name,
        der_sequence(der_utc_time(not_before), der_utc_time(not_after)),
        name,
        subject_public_key)
    return der_sequence(tbs, algorithm, der_bit_string(key.sign_sha256(tbs)))
