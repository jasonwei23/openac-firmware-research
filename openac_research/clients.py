"""Client state as the AP reports it, rebuilt from decrypted WTP Event Requests.

An AP does not answer "who is associated" on request: it pushes events, one
vendor element at a time, inside WTP Event Requests (type 9). The AC keeps its
client table from them, which is why its own list shows MAC, IP, SSID, RSSI and
negotiated rate without polling the AP.

The private types are named by the AP's own element table
(`ap5100-analysis/ap_protocol_map.csv`):

| Type | Symbol | What it carries |
| --- | --- | --- |
| 2 | `sta_asso_req_info` | association request: MAC, then RSSI as a signed 32-bit value |
| 3 | `sta_disasso_info` | deassociation: MAC |
| 77 | `sta_ip` | sequence, MAC, address family, IPv4 |
| 90 | `sta_deauth_implicitly_res_info` | an AP-initiated deauthentication |

Offsets are the ones measured in decrypted traffic:

    p2  70 c9 32 91 cc d1 | ff ff ff bc | 00 00 00 02 | 00 00
        MAC               | RSSI -68    | ?           | ?
    p77 00 01 | cc b5 d1 31 e8 a6 | 01 | c0 a8 63 d7
        seq   | MAC             | af | 192.168.99.215

Only the fields with a checkable value are interpreted; the rest is kept as raw
bytes rather than given a name it has not earned.
"""
import struct

PRIVATE_STA_ASSOC = 2
PRIVATE_STA_DISASSOC = 3
PRIVATE_STA_IP = 77
PRIVATE_STA_DEAUTH = 90

CLIENT_EVENT_TYPES = (PRIVATE_STA_ASSOC, PRIVATE_STA_DISASSOC, PRIVATE_STA_IP,
                      PRIVATE_STA_DEAUTH)
ASSOCIATED = 'associated'
DISASSOCIATED = 'disassociated'


def _mac(raw):
    return ':'.join('%02x' % value for value in raw)


def decode_association(payload):
    """Private 2: MAC plus the RSSI the AC shows in its client list."""
    payload = bytes(payload)
    if len(payload) < 10:
        raise ValueError('association report shorter than MAC plus RSSI')
    return dict(event=ASSOCIATED, mac=_mac(payload[:6]),
                rssi=struct.unpack('!i', payload[6:10])[0],
                trailing=payload[10:])


def decode_disassociation(payload):
    """Private 3: the client left."""
    payload = bytes(payload)
    if len(payload) < 6:
        raise ValueError('deassociation report shorter than a MAC')
    return dict(event=DISASSOCIATED, mac=_mac(payload[:6]), trailing=payload[6:])


def decode_station_ip(payload):
    """Private 77: the address the client ended up with.

    The last four bytes are the IPv4 address, which is checked against the
    address the AC reports for the same client.
    """
    payload = bytes(payload)
    if len(payload) < 13:
        raise ValueError('station address report too short')
    return dict(mac=_mac(payload[2:8]), ipv4='.'.join(
        str(value) for value in payload[-4:]), family=payload[8])


def decode_private(private_type, payload):
    """Decode one client-related private element, or return None."""
    if private_type == PRIVATE_STA_ASSOC:
        return decode_association(payload)
    if private_type == PRIVATE_STA_DISASSOC:
        return decode_disassociation(payload)
    if private_type == PRIVATE_STA_IP:
        return decode_station_ip(payload)
    return None


class ClientTable:
    """The list an AC keeps, fed from the events the AP pushes."""

    def __init__(self):
        self.clients = {}

    def apply(self, private_type, payload, ap=None):
        """Apply one element; returns the record that changed, or None."""
        if private_type == PRIVATE_STA_IP:
            address = decode_station_ip(payload)
            record = self.clients.get(address['mac'])
            if record is None:
                return None
            record['ipv4'] = address['ipv4']
            return record
        event = decode_private(private_type, payload)
        if event is None:
            return None
        if event['event'] == DISASSOCIATED or private_type == PRIVATE_STA_DEAUTH:
            return self.clients.pop(event['mac'], None)
        record = self.clients.setdefault(event['mac'], dict(mac=event['mac']))
        record['rssi'] = event['rssi']
        record['ap'] = ap
        return record

    def snapshot(self):
        return [dict(record) for _mac, record in sorted(self.clients.items())]

    def summary(self):
        """Compact form for the event log: count, then weakest client first."""
        records = self.snapshot()
        weakest = min((record.get('rssi') for record in records
                       if isinstance(record.get('rssi'), int)), default=None)
        return dict(count=len(records), weakest_rssi=weakest,
                    macs=[record['mac'] for record in records])

    def __len__(self):
        return len(self.clients)
