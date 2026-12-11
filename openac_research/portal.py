"""Private type 42, `CWVendorInfo_portal_syn_info` in the AP's symbol table.

The AC sends this payload in five shapes during one adoption, all of them with a
two-byte length in front so that the payload is `2 + length` bytes:

  26 bytes  one portal endpoint: a record id and the portal's HTTP port
  27 bytes  a single trailing flag byte, which follows the portal switches
  70 bytes  one client: a state byte and the client's MAC
  962 bytes six fixed records of the same six value sets, 156 bytes apart
  1034      the same six records, 168 bytes apart

The first three are established, the clocked sizes come from a differential test
on the real AC: changing `portal_para` `portal_port` from 8080 to 8081 moved
exactly the two bytes at offset 8 of all three 26-byte payloads from `1f90` to
`1f91`, and turning the HTTPS, SSO and escape switches on moved the last byte of
the 27-byte payload from 0 to 1. The two large payloads did not change at all
under those switches, so they carry something else - the per-client records are
the only part of this type that follows the client list.

Nothing here is guessed: a field is named only when a test moved it.
"""
import struct

PORTAL_SYNC = 42

PORTAL_ENDPOINT = 26
PORTAL_FLAG = 27
PORTAL_CLIENT = 70
PORTAL_TABLES = (962, 1034)

# The record ids the AC uses for the three endpoint payloads, in the order it
# sends them. Their meaning is not established; they are reproduced because the
# differential showed the port travelling with each of them.
ENDPOINT_RECORD_IDS = (9, 0x13, 8)


def decode_endpoint(payload):
    """One 26-byte endpoint record: a record id and the portal's HTTP port."""
    raw = bytes(payload)
    if len(raw) != PORTAL_ENDPOINT:
        raise ValueError('A portal endpoint payload is %d bytes' % PORTAL_ENDPOINT)
    length, reserved, record_id, _gap, port = struct.unpack_from('!HHHHH', raw)
    if length != PORTAL_ENDPOINT - 2 or reserved != 0:
        raise ValueError('Unexpected portal endpoint header')
    return dict(kind='endpoint', record_id=record_id, port=port)


def encode_endpoint(record_id, port):
    """Build one 26-byte endpoint record around a portal port.

    Layout, all big-endian: length, zero, record id, zero, port, zero, then
    fourteen zero bytes.
    """
    for value, limit, name in ((record_id, 0xffff, 'record id'), (port, 0xffff, 'port')):
        if not isinstance(value, int) or not 0 <= value <= limit:
            raise ValueError('%s outside 16 bits' % name)
    return struct.pack('!HHHHHH', PORTAL_ENDPOINT - 2, 0, record_id, 0, port, 0) + bytes(14)


def decode_flag(payload):
    """The 27-byte payload: a single flag in the last byte."""
    raw = bytes(payload)
    if len(raw) != PORTAL_FLAG:
        raise ValueError('A portal flag payload is %d bytes' % PORTAL_FLAG)
    return dict(kind='flag', flag=raw[PORTAL_FLAG - 1])


def decode_client(payload):
    """One 70-byte per-client record: a state byte and the client's MAC."""
    raw = bytes(payload)
    if len(raw) != PORTAL_CLIENT:
        raise ValueError('A portal client payload is %d bytes' % PORTAL_CLIENT)
    length = struct.unpack_from('!H', raw)[0]
    if length != PORTAL_CLIENT - 2:
        raise ValueError('Unexpected portal client length')
    mac = ':'.join('%02x' % byte for byte in raw[30:36])
    return dict(kind='client', state=raw[5], mac=mac,
                idle=struct.unpack_from('!H', raw, 40)[0])


def encode_client(mac, state=0, idle=0x0fff):
    """Build the 70-byte per-client record the AC sends for one client.

    Layout, all big-endian, from the captured records: length, three zero
    bytes, the state byte, seven zeros, `01`, fifteen zeros, `01`, the MAC, four
    zeros, the idle word, then twenty-eight zeros. Every field the differential
    moved is named; the rest is the fixed skeleton the capture shows.
    """
    parts = str(mac).replace('-', ':').split(':')
    if len(parts) != 6:
        raise ValueError('Not a MAC address: %r' % (mac,))
    try:
        address = bytes(int(part, 16) for part in parts)
    except ValueError:
        raise ValueError('Not a MAC address: %r' % (mac,)) from None
    if not 0 <= int(state) <= 0xff:
        raise ValueError('State outside a byte')
    if not 0 <= int(idle) <= 0xffff:
        raise ValueError('Idle word outside 16 bits')
    return (struct.pack('!H', PORTAL_CLIENT - 2) + bytes(3) + bytes([int(state)])
            + bytes(7) + b'\x01' + bytes(15) + b'\x01' + address + bytes(4)
            + struct.pack('!H', int(idle)) + bytes(28))


def client_element(mac, state=0, idle=0x0fff):
    """The same record wrapped in the vendor element framing the AC uses."""
    from . import radio
    return radio.vendor_element(PORTAL_SYNC, encode_client(mac, state, idle))


def decode_tables(payload):
    """The two large payloads: six fixed records of four values each.

    The record size is read from the payload's own size rather than assumed: the
    962-byte form spaces its records 156 bytes apart and the 1034-byte form 168,
    and both carry the same six value sets. The values are byte counts that no
    test has moved yet, so they are reported as numbers, not as fields.
    """
    raw = bytes(payload)
    shape = {962: (156, 35), 1034: (168, 59)}.get(len(raw))
    if shape is None:
        raise ValueError('Not one of the recorded portal table sizes')
    stride, first_value = shape
    records = []
    for index in range(6):
        start = 29 + index * stride
        if start + first_value + 8 > len(raw):
            break
        values = [struct.unpack_from('!H', raw, start + first_value + 4 * slot)[0]
                  for slot in range(4)]
        records.append(dict(record_id=raw[start], values=values))
    return dict(kind='tables', declared_id=raw[5], record_size=stride,
                records=records)


def decode_portal_sync(payload):
    """Decode one private-42 payload, whatever of the five shapes it is."""
    raw = bytes(payload)
    if len(raw) == PORTAL_ENDPOINT:
        return decode_endpoint(raw)
    if len(raw) == PORTAL_FLAG:
        return decode_flag(raw)
    if len(raw) == PORTAL_CLIENT:
        return decode_client(raw)
    if len(raw) in PORTAL_TABLES:
        return decode_tables(raw)
    return dict(kind='unknown', length=len(raw))


def endpoint_payloads(port):
    """The three endpoint payloads the AC sends, in its order, for one port."""
    return [encode_endpoint(record_id, port) for record_id in ENDPOINT_RECORD_IDS]
