"""Pure-Python AES with CBC mode.

The standard library has no AES and this repository ships no third-party
code, so the FIPS-197 algorithm is implemented directly. It is used only to
protect CAPWAP control datagrams; it is not a general-purpose crypto library
and offers no side-channel hardening.
"""

_BLOCK = 16


def _build_tables():
    """Derive the S-box from the field inverse and affine map (FIPS-197 5.1.1)."""
    def inverse(a):
        if a == 0:
            return 0
        for candidate in range(1, 256):
            if _gmul(a, candidate) == 1:
                return candidate
        raise AssertionError('unreachable')

    def rotl8(value, shift):
        return ((value << shift) | (value >> (8 - shift))) & 0xff

    sbox = []
    for a in range(256):
        b = inverse(a)
        sbox.append(b ^ rotl8(b, 1) ^ rotl8(b, 2) ^ rotl8(b, 3) ^ rotl8(b, 4) ^ 0x63)
    inverse_box = [0] * 256
    for index, value in enumerate(sbox):
        inverse_box[value] = index
    return sbox, inverse_box


def _gmul(a, b):
    result = 0
    for _ in range(8):
        if b & 1:
            result ^= a
        high = a & 0x80
        a = (a << 1) & 0xff
        if high:
            a ^= 0x1b
        b >>= 1
    return result


SBOX, INV_SBOX = _build_tables()
RCON = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36]


class Aes:
    """AES block cipher for 16, 24 or 32-byte keys."""

    def __init__(self, key):
        key = bytes(key)
        if len(key) not in (16, 24, 32):
            raise ValueError('AES key must be 16, 24 or 32 bytes')
        self.rounds = {16: 10, 24: 12, 32: 14}[len(key)]
        self.round_keys = self._expand(key)

    @staticmethod
    def _expand(key):
        words = [list(key[i:i + 4]) for i in range(0, len(key), 4)]
        total = 4 * (len(key) // 4 + 7)
        for i in range(len(key) // 4, total):
            temp = list(words[i - 1])
            if i % (len(key) // 4) == 0:
                temp = temp[1:] + temp[:1]
                temp = [SBOX[b] for b in temp]
                temp[0] ^= RCON[i // (len(key) // 4) - 1]
            elif len(key) == 32 and i % 8 == 4:
                temp = [SBOX[b] for b in temp]
            words.append([words[i - len(key) // 4][j] ^ temp[j] for j in range(4)])
        return [sum(words[i:i + 4], []) for i in range(0, len(words), 4)]

    def encrypt_block(self, block):
        if len(block) != _BLOCK:
            raise ValueError('AES block must be 16 bytes')
        state = list(block)
        self._add_round_key(state, 0)
        for round_number in range(1, self.rounds):
            state = self._sub_bytes(state)
            state = self._shift_rows(state)
            state = self._mix_columns(state)
            self._add_round_key(state, round_number)
        state = self._sub_bytes(state)
        state = self._shift_rows(state)
        self._add_round_key(state, self.rounds)
        return bytes(state)

    def decrypt_block(self, block):
        if len(block) != _BLOCK:
            raise ValueError('AES block must be 16 bytes')
        state = list(block)
        self._add_round_key(state, self.rounds)
        for round_number in range(self.rounds - 1, 0, -1):
            state = self._inv_shift_rows(state)
            state = [INV_SBOX[b] for b in state]
            self._add_round_key(state, round_number)
            state = self._inv_mix_columns(state)
        state = self._inv_shift_rows(state)
        state = [INV_SBOX[b] for b in state]
        self._add_round_key(state, 0)
        return bytes(state)

    def _add_round_key(self, state, round_number):
        key = self.round_keys[round_number]
        for i in range(_BLOCK):
            state[i] ^= key[i]

    @staticmethod
    def _sub_bytes(state):
        return [SBOX[b] for b in state]

    @staticmethod
    def _shift_rows(state):
        out = [0] * _BLOCK
        for column in range(4):
            for row in range(4):
                out[column * 4 + row] = state[((column + row) % 4) * 4 + row]
        return out

    @staticmethod
    def _inv_shift_rows(state):
        out = [0] * _BLOCK
        for column in range(4):
            for row in range(4):
                out[((column + row) % 4) * 4 + row] = state[column * 4 + row]
        return out

    @staticmethod
    def _mix_columns(state):
        out = list(state)
        for column in range(4):
            a = state[column * 4:column * 4 + 4]
            out[column * 4 + 0] = _gmul(a[0], 2) ^ _gmul(a[1], 3) ^ a[2] ^ a[3]
            out[column * 4 + 1] = a[0] ^ _gmul(a[1], 2) ^ _gmul(a[2], 3) ^ a[3]
            out[column * 4 + 2] = a[0] ^ a[1] ^ _gmul(a[2], 2) ^ _gmul(a[3], 3)
            out[column * 4 + 3] = _gmul(a[0], 3) ^ a[1] ^ a[2] ^ _gmul(a[3], 2)
        return out

    @staticmethod
    def _inv_mix_columns(state):
        out = list(state)
        for column in range(4):
            a = state[column * 4:column * 4 + 4]
            out[column * 4 + 0] = (_gmul(a[0], 14) ^ _gmul(a[1], 11)
                                   ^ _gmul(a[2], 13) ^ _gmul(a[3], 9))
            out[column * 4 + 1] = (_gmul(a[0], 9) ^ _gmul(a[1], 14)
                                   ^ _gmul(a[2], 11) ^ _gmul(a[3], 13))
            out[column * 4 + 2] = (_gmul(a[0], 13) ^ _gmul(a[1], 9)
                                   ^ _gmul(a[2], 14) ^ _gmul(a[3], 11))
            out[column * 4 + 3] = (_gmul(a[0], 11) ^ _gmul(a[1], 13)
                                   ^ _gmul(a[2], 9) ^ _gmul(a[3], 14))
        return out


def cbc_encrypt(cipher, iv, data):
    """CBC encrypt with PKCS#7 padding is NOT applied; callers pad explicitly."""
    if len(iv) != _BLOCK:
        raise ValueError('CBC IV must be 16 bytes')
    if len(data) % _BLOCK:
        raise ValueError('CBC input must be a multiple of the block size')
    out = bytearray()
    previous = bytes(iv)
    for offset in range(0, len(data), _BLOCK):
        block = bytes(x ^ y for x, y in zip(data[offset:offset + _BLOCK], previous))
        previous = cipher.encrypt_block(block)
        out += previous
    return bytes(out)


def cbc_decrypt(cipher, iv, data):
    if len(iv) != _BLOCK:
        raise ValueError('CBC IV must be 16 bytes')
    if len(data) % _BLOCK:
        raise ValueError('CBC input must be a multiple of the block size')
    out = bytearray()
    previous = bytes(iv)
    for offset in range(0, len(data), _BLOCK):
        block = data[offset:offset + _BLOCK]
        plain = cipher.decrypt_block(block)
        out += bytes(x ^ y for x, y in zip(plain, previous))
        previous = block
    return bytes(out)
