"""Private type 42, `CWVendorInfo_portal_syn_info` in the AP's symbol table.

The AC sends this payload in four shapes during one adoption, all of them with a
two-byte length in front so that the payload is `2 + length` bytes:

  26 bytes  one portal endpoint: a record id and the portal's HTTP port
  27 bytes  a single trailing flag byte, which follows the portal switches
  70 bytes  one client: a state byte and the client's MAC
  962+      a free-auth rule table: a 26-byte header, then one record per
            policy, 156 bytes apart in the IPv4 table and 168 in the IPv6 one

The portal shapes come from a differential on the real AC: changing
`portal_para` `portal_port` from 8080 to 8081 moved exactly the two bytes at
offset 8 of all three 26-byte payloads from `1f90` to `1f91`, and turning the
HTTPS, SSO and escape switches on moved the last byte of the 27-byte payload
from 0 to 1.

The two large payloads are the AC's `free_auth_list` - the policies that let a
client reach a destination without authenticating. Three captures settled them,
each after `save_cfg` and a reboot so the push could be decrypted: first one
policy whose every field was unique, then an IPv6 one and a MAC one, then a
disabled one. The policy id the AC's API reports is the first word of a record,
and setting one field moved exactly one slot, which is how `_V4` and `_V6` below
were filled in. Nothing here is guessed: a field is named only when a test moved
it.
"""
import ipaddress
import socket
import struct

PORTAL_SYNC = 42

PORTAL_ENDPOINT = 26
PORTAL_FLAG = 27
PORTAL_CLIENT = 70

# A free-auth table: a 26-byte header (two-byte length, four bytes of kind, a
# one-byte record count in the last byte) and then fixed-width records.
TABLE_HEADER = 26
RECORD_V4 = 156
RECORD_V6 = 168
TABLE_KIND_V4 = 6
TABLE_KIND_V6 = 17

# Where each field sits inside a record, measured by moving it on the AC. The
# match type is one byte at offset 4 (1 for a MAC rule, 0 for a five-tuple one);
# the three bytes after it are zero.
_V4 = dict(flags=4, src_address=8, src_mask=12, vlan=16, mac=20, dst_address=28,
           dst_mask=32, src_port=36, dst_port=44, protocol=52)
_V6 = dict(flags=4, src_address=8, src_prefix=24, mac=32, dst_address=38,
           dst_prefix=56, src_port=60, dst_port=68, protocol=76)

PROTOCOL_NUMBERS = {'udp': 17, 'tcp': 6, 'icmp': 1}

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
    """One of the two free-auth rule tables, both shapes decoded properly.

    A differential on the real AC (add a policy whose every field is unique,
    save, reboot, diff the captured push) turned the payload from "six records
    of four values" into the AC's own `free_auth_list`:

      * the record count sits at offset 25, one byte, and the records follow a
        26-byte header at a fixed stride of 156 (IPv4) or 168 (IPv6);
      * offset 0 of a record is the policy id the AC's API reports, offset 4 is
        the match type (0 five-tuple, 1 MAC), and the address, port and protocol
        slots are the ones `encode_tables()` writes;
      * the AC keeps one table per address family. A policy with IPv4 addresses
        travels only in the 156-byte table, one with IPv6 addresses only in the
        168-byte table, and a policy with no addresses (the six built-in port
        rules, and a MAC rule) travels in both.

    `declared` is the two-byte length in front of the table and `kind` is the
    byte at offset 5, which is 6 for the IPv4 table and 17 for the IPv6 one.
    """
    raw = bytes(payload)
    if len(raw) < TABLE_HEADER:
        raise ValueError('Too short to be a free-auth table')
    declared, kind = struct.unpack_from('!H', raw)[0], raw[5]
    if declared != len(raw) - 2 or kind not in (TABLE_KIND_V4, TABLE_KIND_V6):
        raise ValueError('Not one of the recorded free-auth tables')
    stride = RECORD_V4 if kind == TABLE_KIND_V4 else RECORD_V6
    count = raw[TABLE_HEADER - 1]
    records = []
    for index in range(count):
        start = TABLE_HEADER + index * stride
        record = raw[start:start + stride]
        if len(record) != stride:
            raise ValueError('The table is shorter than its own record count')
        records.append(decode_record(record, stride))
    return dict(kind='tables', address_family='ipv4' if stride == RECORD_V4 else 'ipv6',
                declared=declared, kind_byte=kind, record_size=stride,
                records=records)


def decode_record(record, stride=RECORD_V4):
    """One rule, read with the offsets the differential pinned down."""
    layout = _V6 if stride == RECORD_V6 else _V4
    address = layout['src_address']
    size = 16 if stride == RECORD_V6 else 4
    row = dict(record_id=struct.unpack_from('!I', record, 0)[0],
               match_type=('mac' if record[layout['flags']] & 1 else 'quintuple'),
               src_mac=':'.join('%02x' % byte for byte in
                                record[layout['mac']:layout['mac'] + 6]),
               src_port=struct.unpack_from('!I', record, layout['src_port'])[0],
               src_port_end=struct.unpack_from('!I', record, layout['src_port'] + 4)[0],
               dst_port=struct.unpack_from('!I', record, layout['dst_port'])[0],
               dst_port_end=struct.unpack_from('!I', record, layout['dst_port'] + 4)[0],
               protocol=struct.unpack_from('!I', record, layout['protocol'])[0])
    if size == 16:
        row['src_address'] = str(ipaddress.IPv6Address(record[address:address + 16]))
        row['src_prefix'] = struct.unpack_from('!I', record, layout['src_prefix'])[0]
        row['dst_address'] = str(ipaddress.IPv6Address(
            record[layout['dst_address']:layout['dst_address'] + 16]))
        row['dst_prefix'] = struct.unpack_from('!I', record, layout['dst_prefix'])[0]
    else:
        row['src_address'] = socket.inet_ntoa(record[address:address + 4])
        row['src_mask'] = socket.inet_ntoa(record[layout['src_mask']:layout['src_mask'] + 4])
        row['dst_address'] = socket.inet_ntoa(
            record[layout['dst_address']:layout['dst_address'] + 4])
        row['dst_mask'] = socket.inet_ntoa(record[layout['dst_mask']:layout['dst_mask'] + 4])
    return row


def split_ports(text):
    """`1234-1235` as (1234, 1235); the AC writes the two ends separately."""
    if isinstance(text, int):
        return text, text
    text = (text or '').strip()
    if not text:
        return 0, 0
    low, _, high = text.partition('-')
    low, high = int(low, 10), int(high or low, 10)
    return low, high


def address_sets(row):
    """Which of the two tables a policy belongs in.

    A policy that names an address of one family only goes into that family's
    table; a policy with no address at all applies to both.
    """
    families = set()
    for key in ('src_ip_set', 'dst_ip_set'):
        text = (row.get(key) or '').strip()
        if text:
            families.add(ipaddress.ip_network(text, strict=False).version)
    return families or {4, 6}


def encode_tables(policies):
    """Build both free-auth tables from the AC's `free_auth_list` rows.

    Returns (ipv4 table, ipv6 table) as the two payloads the AC sends, each with
    its two-byte length in front - the same framing `decode_tables()` reads.
    A disabled policy has no record at all: turning a probe off left both
    tables byte-identical, so only enabled rows are built. The rows are ordered
    by name, which is the order the AC's own push uses.
    """
    enabled = [row for row in policies if row.get('enable') != 'off']
    v4, v6 = [], []
    for row in sorted(enabled, key=lambda entry: (entry.get('name') or '',
                                                 int(entry.get('id') or 0))):
        families = address_sets(row)
        if 4 in families:
            v4.append(encode_record(row, RECORD_V4))
        if 6 in families:
            v6.append(encode_record(row, RECORD_V6))
    return _table(v4, TABLE_KIND_V4), _table(v6, TABLE_KIND_V6)


def _table(records, kind):
    """A whole table: the 26-byte header, then one record per policy."""
    stride = RECORD_V4 if kind == TABLE_KIND_V4 else RECORD_V6
    for record in records:
        if len(record) != stride:
            raise ValueError('A record of the wrong width for this table')
    declared = TABLE_HEADER - 2 + len(records) * stride
    header = (struct.pack('!H', declared) + bytes([0, 0, 0, kind])
              + bytes(TABLE_HEADER - 7) + bytes([len(records)]))
    return header + b''.join(records)


def encode_record(row, stride=RECORD_V4):
    """One rule in the width its table uses."""
    layout = _V6 if stride == RECORD_V6 else _V4
    record = bytearray(stride)
    struct.pack_into('!I', record, 0, int(row.get('id') or 0))
    record[layout['flags']] = 1 if row.get('match_type') == 'mac' else 0
    mac = (row.get('src_mac') or '').replace('-', ':')
    if mac:
        record[layout['mac']:layout['mac'] + 6] = bytes(
            int(part, 16) for part in mac.split(':'))
    for key, address_key, prefix_key in (('src_ip_set', 'src_address', 'src_prefix'),
                                         ('dst_ip_set', 'dst_address', 'dst_prefix')):
        text = (row.get(key) or '').strip()
        if not text:
            continue
        network = ipaddress.ip_network(text, strict=False)
        at = layout[address_key]
        if stride == RECORD_V6:
            if network.version != 6:
                raise ValueError('%s is not an IPv6 set' % key)
            record[at:at + 16] = network.network_address.packed
            struct.pack_into('!I', record, layout[prefix_key], network.prefixlen)
        else:
            if network.version != 4:
                raise ValueError('%s is not an IPv4 set' % key)
            record[at:at + 4] = network.network_address.packed
            mask = layout['src_mask'] if key == 'src_ip_set' else layout['dst_mask']
            record[mask:mask + 4] = network.netmask.packed
    for base_key, values_key in (('src_port', 'src_port'), ('dst_port', 'dst_port')):
        low, high = split_ports(row.get(values_key))
        struct.pack_into('!I', record, layout[base_key], low)
        struct.pack_into('!I', record, layout[base_key] + 4, high)
    # A MAC rule carries no protocol: the AC writes zero even when the row still
    # names one.
    protocol = 0 if row.get('match_type') == 'mac' else _protocol_number(row.get('protocol'))
    struct.pack_into('!I', record, layout['protocol'], protocol)
    return bytes(record)


def _protocol_number(value):
    name = (value or 'udp').strip().lower()
    if name not in PROTOCOL_NUMBERS:
        raise ValueError('Unsupported protocol %r' % (value,))
    return PROTOCOL_NUMBERS[name]


def decode_portal_sync(payload):
    """Decode one private-42 payload, whatever shape it is."""
    raw = bytes(payload)
    if len(raw) == PORTAL_ENDPOINT:
        return decode_endpoint(raw)
    if len(raw) == PORTAL_FLAG:
        return decode_flag(raw)
    if len(raw) == PORTAL_CLIENT:
        return decode_client(raw)
    if len(raw) >= TABLE_HEADER and raw[5] in (TABLE_KIND_V4, TABLE_KIND_V6):
        return decode_tables(raw)
    return dict(kind='unknown', length=len(raw))



def endpoint_payloads(port):
    """The three endpoint payloads the AC sends, in its order, for one port."""
    return [encode_endpoint(record_id, port) for record_id in ENDPOINT_RECORD_IDS]
