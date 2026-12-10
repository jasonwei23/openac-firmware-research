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
PRIVATE_STA_ASSOC_RES = 4
PRIVATE_STA_DISASSOC = 3
PRIVATE_STA_IP = 77
PRIVATE_ROAMING_RESULT = 89
PRIVATE_STA_DEAUTH = 90

CLIENT_EVENT_TYPES = (PRIVATE_STA_ASSOC, PRIVATE_STA_DISASSOC, PRIVATE_STA_IP,
                      PRIVATE_STA_DEAUTH, PRIVATE_ROAMING_RESULT)
ASSOCIATED = 'associated'
DISASSOCIATED = 'disassociated'
ROAMED = 'roamed'


def _mac(raw):
    return ':'.join('%02x' % value for value in raw)


def decode_association(payload):
    """Private 2: MAC plus the RSSI the AC shows in its client list.

    Two shapes were captured. The first starts with the MAC and is 16 bytes; the
    second, from the same AP after a reboot, carries a two-byte `(band, 1)`
    prefix and is 18 bytes. A prefix is only stripped when the byte after it is
    `1` and the resulting RSSI is a plausible signal, so a MAC whose first bytes
    happen to look like a band is not eaten.
    """
    payload = bytes(payload)
    band = None
    if len(payload) >= 18 and payload[0] in (1, 2) and payload[1] == 1:
        candidate = struct.unpack('!i', payload[8:12])[0]
        if -110 <= candidate <= 0:
            band, payload = payload[0], payload[2:]
    if len(payload) < 10:
        raise ValueError('association report shorter than MAC plus RSSI')
    record = dict(event=ASSOCIATED, mac=_mac(payload[:6]),
                  rssi=struct.unpack('!i', payload[6:10])[0],
                  trailing=payload[10:])
    if band is not None:
        record['band'] = band
    return record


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


def association_response(payload):
    """Private 4, `sta_asso_res_info`: the AC's acknowledgement of an association.

    Every captured pair follows one rule: the AC sends back the AP's own report
    with the four RSSI bytes zeroed, inside a WTP Event Response that carries the
    request's sequence id.

        report  02 01 e2 f1 e1 0b 52 42 | ff ff ff d6 | 00 00 00 02 | 20 00
        reply   02 01 e2 f1 e1 0b 52 42 | 00 00 00 00 | 00 00 00 02 | 20 00
    """
    payload = bytearray(payload)
    offset = 8 if len(payload) >= 18 and payload[0] in (1, 2) and payload[1] == 1 else 6
    if len(payload) < offset + 4:
        raise ValueError('association report shorter than MAC plus RSSI')
    payload[offset:offset + 4] = bytes(4)
    return bytes(payload)


def decode_roaming_result(payload):
    """Private 89: the AC tells an AP where one of its clients went.

    Captured while a phone walked between the two APs. The AC sent this to the
    AP the client left, followed by private 90 naming the same client, which is
    what fixes the reading of the two addresses: offset 10 is the AP receiving
    the message (the one that lost the client) and offset 16 the AP that gained
    it, with its radio at offset 48.

        0002 | 00000001 | 00000002 | 74 39 89 ff b8 ca | 74 39 89 ff c1 ac
        band   ?          ?          AP that lost it    AP that gained it
        e2 f1 e1 0b 52 42 | 03 | 00 * 15 | 01 01 02 01 | 74 39 89 ff c1 ad | 34
        client MAC          ?                          its 5 GHz radio
    """
    payload = bytes(payload)
    if len(payload) < 28:
        raise ValueError('roaming result shorter than its two APs and a MAC')
    record = dict(event=ROAMED, band=struct.unpack_from('!H', payload, 0)[0],
                  from_ap=_mac(payload[10:16]), to_ap=_mac(payload[16:22]),
                  mac=_mac(payload[22:28]), trailing=payload[28:])
    if len(payload) >= 54:
        record['target_radio'] = _mac(payload[48:54])
    return record


def decode_implicit_deauth(payload):
    """Private 90: drop this client, it is served elsewhere now.

        band | flags | client MAC
        02   | 06    | e2 f1 e1 0b 52 42
    """
    payload = bytes(payload)
    if len(payload) < 8:
        raise ValueError('implicit deauthentication shorter than a MAC')
    return dict(event=DISASSOCIATED, band=payload[0], flags=payload[1],
                mac=_mac(payload[2:8]))


def decode_private(private_type, payload):
    """Decode one client-related private element, or return None."""
    if private_type == PRIVATE_STA_ASSOC:
        return decode_association(payload)
    if private_type == PRIVATE_STA_DISASSOC:
        return decode_disassociation(payload)
    if private_type == PRIVATE_STA_IP:
        return decode_station_ip(payload)
    if private_type == PRIVATE_ROAMING_RESULT:
        return decode_roaming_result(payload)
    if private_type == PRIVATE_STA_DEAUTH:
        return decode_implicit_deauth(payload)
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
        if event['event'] == ROAMED:
            record = self.clients.setdefault(event['mac'], dict(mac=event['mac']))
            record['roamed_from'] = event['from_ap']
            record['ap'] = event['to_ap']
            return record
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
