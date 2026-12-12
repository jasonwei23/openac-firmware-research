"""AC-side CAPWAP control state machine.

This is the part that turns received messages into replies. It is transport
agnostic: hand it one datagram and it returns the datagram to send back, or
None when nothing is owed.

Scope, stated plainly:

  * Discovery Request/Response is clear text on UDP 5246 (RFC 5415 4.1) and is
    implemented here in full.
  * Every other control message must arrive over the DTLS channel; RFC 5415
    4.1 requires a clear text receiver to drop it. `allow_plaintext_control`
    exists for loopback and simulator experiments only, and messages decrypted
    from a `dtls.DtlsServer` are passed in with `trusted=True`.
  * Configuration Updates are built from the element layouts in
    ap5100-analysis/deep/protocol_shapes.json. They are still unverified
    against a real AP: nothing here knows yet what the AP accepts after Join.
"""
from . import (capwap, clients, crypto, dtls, elements as element_types, portal,
               radio, roam, system_push, vendor_codec)
from .vendor_codec import (ELEMENT_TYPE as VENDOR_ELEMENT_TYPE, OBSERVED_VENDOR_FIELD,
                          VendorElement, encode_element as encode_vendor)
from . import wlan as wlan_module
from .wlan import (BANDWIDTH_CONTROL, CONFIG_EXTENSION, WLAN_LIST, decode_wlan_list,
                   encode_add_wlan, encode_bandwidth_control, encode_config_extension,
                   encode_radio, encode_security, encode_wlan_list, encode_wlan_removal)

import struct

RESULT_SUCCESS = 0
RESULT_UNRECOGNIZED_REQUEST = 19

STATE_DISCOVERED = 'discovered'
STATE_JOINED = 'joined'
STATE_CONFIGURED = 'configured'
STATE_RUN = 'run'

# In a recorded AC message the control header starts after the 8-byte CAPWAP
# header: type (4 bytes), sequence (1), element length (2), flags (1).
JOIN_TEMPLATE_SEQUENCE = 12


def join_request_mac(message):
    """The AP's own MAC out of the WTP Board Data (element 38) in a Join Request.

    The payload opens with a twelve-byte header and then the usual type/length
    list; type 4 is the MAC, six bytes. Both APs here send it, which is how a
    stand-in AC learns which AP a JOIN came from - the DTLS peer address is the
    AP's IPv4 address and says nothing about the MAC the AC's own tables use.
    """
    for kind, value in message.get('elements') or ():
        if kind != 38:
            continue
        at = value.find(b'\x00\x04\x00\x06')
        if at != -1 and len(value) >= at + 10:
            return ':'.join('%02x' % octet for octet in value[at + 4:at + 10])
    return None


def result_code_element(code):
    return capwap.encode_element(capwap.EL_RESULT_CODE, int(code).to_bytes(4, 'big'))


def ac_name_element(name):
    if isinstance(name, str):
        name = name.encode('utf-8')
    return capwap.encode_element(capwap.EL_AC_NAME, bytes(name))


def ac_descriptor_element(stations=0, limit=0, active_wtps=0, max_wtps=0,
                          security=0, rmac_field=0, reserved1=0,
                          dtls_policy=capwap.DTLS_POLICY_CLEAR):
    """AC Descriptor (element 1), the 12-byte fixed part of RFC 5415 4.6.1.

    The AP parses this element in a Discovery Response. `dtls_policy` states
    the data channel policy. Nothing here implements the data channel, so the
    default declares the clear text option instead of promising DTLS on it.
    """
    payload = struct.pack('!HHHHBBBB', stations, limit, active_wtps, max_wtps,
                          security, rmac_field, reserved1, dtls_policy)
    return capwap.encode_element(capwap.EL_AC_DESCRIPTOR, payload)


def idle_timeout_element(seconds=300):
    """Idle Timeout (element 23), u32 seconds. RFC 5415 4.7.8 defaults to 300."""
    return capwap.encode_element(23, struct.pack('!I', seconds))


def control_ipv4_element(address):
    return capwap.encode_element(capwap.EL_CAPWAP_CONTROL_IPV4, bytes(address))


def private_element(private_type, payload, vendor_field=OBSERVED_VENDOR_FIELD, vendor_type=0):
    """Wrap one private payload in the observed element-37 framing."""
    return encode_vendor(VendorElement(vendor_field, vendor_type, private_type,
                                       bytes(payload)))


def add_wlan_fields(radio_id, wlan_id, ssid=b'', *, capability=0,
                    key_index_and_status='0000', group_tsc='000000000000',
                    qos=0, auth_type=0, mac_mode=0, tunnel_mode=0, suppress_ssid=0):
    """Build the field dict expected by wlan.encode_add_wlan.

    The AP keeps only the last of the five one-byte flags, Suppress SSID, so a
    WLAN is hidden unless that byte is zero; the default broadcasts the SSID,
    because a hidden WLAN is invisible to a scan and looks like a refusal.
    """
    fields = dict(radio_id=radio_id, wlan_id=wlan_id, capability=capability,
                  key_index_and_status=key_index_and_status, group_tsc=group_tsc,
                  qos=qos, auth_type=auth_type, mac_mode=mac_mode,
                  tunnel_mode=tunnel_mode, suppress_ssid=suppress_ssid)
    if isinstance(ssid, str):
        ssid = ssid.encode('utf-8')
    fields['ssid_hex'] = bytes(ssid).hex()
    return fields


def add_wlan_element(fields, key=b'', vendor_field=OBSERVED_VENDOR_FIELD, vendor_type=0):
    payload = encode_add_wlan(fields, key)
    element_types.check_length(1024, len(payload))
    return private_element(1024, payload, vendor_field, vendor_type)


def wlan_list_element(entries, header_u32=1, vendor_field=OBSERVED_VENDOR_FIELD, vendor_type=0):
    """Private 30, one (radio, SSID) per entry.

    The AP-side handler removes each listed WLAN, so this is a removal list
    rather than a configuration push. The AC300 registry bounds the payload to
    8 + 33 * n with n <= 48, which is also the largest list the vendor encoder
    can produce in one element.
    """
    payload = encode_wlan_list(dict(header_u32=header_u32, entries=entries))
    element_types.check_length(30, len(payload), private=True)
    return private_element(30, payload, vendor_field, vendor_type)


def psk_security_fields(private_type, radio_id, wlan_id, *, auth_type,
                        encryption_algorithm, vlan_candidate=1,
                        key_update_interval=3600, mode=1, header_u16_4=0,
                        header_u8_6=0, header_u8_7=0):
    """Fields for security modes 1 (WPA-PSK) and 4 (WPA3-SAE, same shape).

    auth_type and encryption_algorithm have no established enum names in the
    static evidence, so both must be supplied explicitly rather than guessed.
    """
    return dict(radio_id=radio_id, wlan_id=wlan_id, vlan_candidate=vlan_candidate,
                header_u16_4=header_u16_4, header_u8_6=header_u8_6,
                header_u8_7=header_u8_7, security_mode=mode, auth_type=auth_type,
                encryption_algorithm=encryption_algorithm,
                key_update_interval=key_update_interval)


def security_element(private_type, fields, secret=b'',
                     vendor_field=OBSERVED_VENDOR_FIELD, vendor_type=0):
    return private_element(private_type, encode_security(private_type, fields, secret),
                           vendor_field, vendor_type)


def radio_element(fields, capability_word0=0, capability_word2=0,
                  vendor_field=OBSERVED_VENDOR_FIELD, vendor_type=0):
    return private_element(8, encode_radio(fields, capability_word0, capability_word2),
                           vendor_field, vendor_type)


# Byte layouts captured from a real AC adopting a factory-default AP. Both
# SSIDs it created use exactly this pair of elements inside one Configuration
# Update Request, and the AP brings them on air:
#
#   element 1024  01 01 8000 0000 0000 0000000000 00 0000 01 01 "IOTWifi"
#   element 37    12345678 0063 0063 001a
#                 01 01 0000 0064 0300 01 03 02 00015180 0009 "962978926"
#
# so element 1024 is a *top level* element with capability 0x8000 and the flag
# block 00 00 00 01 01, the private 99 block repeats the type in both header
# words, carries a security index of its own (1 for the first WLAN, 4 for the
# second), and its mode-2 body is the key update interval, the secret length
# and the secret, with no cipher byte in between.
VENDOR_WLAN_CAPABILITY = 0x8000
VENDOR_WLAN_FLAGS = b'\x00\x00\x00\x01\x01'
VENDOR_SECURITY_MODE = 2
# The vendor does not send a WLAN in a Configuration Update Request (type 7):
# the capture shows message type 0x0033DD01 carrying element 1024 plus private
# 99, and the AP only acts on that type. That message's CAPWAP header also sets
# RID 1, WBID 1 and the T bit, so its second word reads 0x43 where ours is 0x00.
VENDOR_WLAN_MESSAGE_TYPE = 0x0033DD01
# The AP answers an ADD_WLAN on the next type up, carrying the same ID. Its
# result code is the only way to tell an accepted service from a dropped one.
VENDOR_WLAN_ACK_TYPE = 0x0033DD02
# Private 65, which the element table calls the AP config checksum.
CONFIG_CHECKSUM = 65
# Private 133 `cfg_check_rslt`: the vendor AC's answer to that report, one byte
# 0x01 in the only capture that carries it.
CONFIG_CHECK_RESULT = 133
VENDOR_WLAN_HEADER = dict(rid=1, wbid=1, t=1)
VENDOR_SECURITY_AUTH = 3
# The fixed run of the security element after the VLAN: 0064 03 00.
VENDOR_SECURITY_U16 = 100
VENDOR_SECURITY_U8_6 = 3
VENDOR_SECURITY_U8_7 = 0
VENDOR_VLAN = 0
VENDOR_KEY_UPDATE = 86400

# Security modes, read off the AC's own configuration and confirmed on the air:
# IOTWifi carries 1, RoomWifi 4, and the AC's two matching fields are
# `encryption` 1 and 4. A value outside this set is dropped by the AP before it
# answers, which looks exactly like a refusal.
WLAN_ENCRYPTION_OPEN = 0
WLAN_ENCRYPTION_WPA_WPA2 = 1
WLAN_ENCRYPTION_WPA2_WPA3 = 4
WLAN_ENCRYPTION_WPA_ENTERPRISE = 2
WLAN_ENCRYPTIONS = (WLAN_ENCRYPTION_OPEN, WLAN_ENCRYPTION_WPA_WPA2,
                    WLAN_ENCRYPTION_WPA_ENTERPRISE,
                    WLAN_ENCRYPTION_WPA2_WPA3)


def vendor_wlan_elements(radio_id, wlan_id, ssid, psk=b'', *,
                         encryption=WLAN_ENCRYPTION_WPA_WPA2,
                         vlan_candidate=VENDOR_VLAN, key_update=VENDOR_KEY_UPDATE,
                         hidden=False, radius=None):
    """Add WLAN plus security, byte for byte as the vendor AC sends them.

    Both captured bodies carry the security mode twice — right after the radio
    and again after the fixed `0000 0064 0300` run — so both are written here.
    Hiding the SSID is *not* reproduced: the flag block of element 1024 is sent
    exactly as captured, which is a broadcasting service.
    """
    ssid = ssid.encode('utf-8') if isinstance(ssid, str) else bytes(ssid)
    psk = psk.encode('utf-8') if isinstance(psk, str) else bytes(psk)
    if not 0 < len(ssid) <= 32:
        raise ValueError('SSID must be one to 32 bytes')
    if encryption not in WLAN_ENCRYPTIONS:
        raise ValueError('encryption must be 0, 1 or 4')
    # The five flag bytes end with the broadcast switch: a service the AC hides
    # carries 0 there and 1 in every other capture.
    flags = VENDOR_WLAN_FLAGS[:4] + bytes([0 if hidden else 1])
    add_wlan = capwap.encode_element(1024, (
        bytes([radio_id & 0xff, wlan_id & 0xff])
        + VENDOR_WLAN_CAPABILITY.to_bytes(2, 'big')
        + bytes(2) + bytes(2) + bytes(6) + flags + ssid))
    # The AC sends the security element even for an open service: it is the
    # service parameter, not just the key. Without it the AP drops the service
    # silently, the same way it drops one whose bandwidth control never follows.
    fields = dict(radio_id=radio_id, wlan_id=wlan_id, vlan_candidate=vlan_candidate,
                  header_u16_4=VENDOR_SECURITY_U16, header_u8_6=VENDOR_SECURITY_U8_6,
                  header_u8_7=VENDOR_SECURITY_U8_7, security_mode=encryption)
    if encryption != WLAN_ENCRYPTION_OPEN:
        # key_update_interval is sent in every secured mode, enterprise included,
        # which is what the AC's validator insists on before it accepts one.
        fields.update(auth_type=VENDOR_SECURITY_AUTH, encryption_algorithm=wlan_module.ENC_AES,
                      key_update_interval=key_update, redacted_secret_length=len(psk))
    if encryption == WLAN_ENCRYPTION_WPA_ENTERPRISE:
        if not radius:
            raise ValueError('An enterprise service needs radius={ip, port, acct_port, key}')
        address = _ipv4_octets(radius['ip'])
        # The capture repeats the same server three times, for the primary and
        # the two it does not have; the ports are authentication, accounting, 0.
        fields.update(addresses=[dict(family=1, address_hex=address.hex())] * 3,
                      ports_or_options=(int(radius.get('port', 1812)),
                                        int(radius.get('acct_port', 0)), 0))
        psk = radius.get('key', psk)
        if isinstance(psk, str):
            psk = psk.encode('utf-8')
        fields['redacted_secret_length'] = len(psk)
        if not psk:
            raise ValueError('An enterprise service needs a shared key')
    elif encryption != WLAN_ENCRYPTION_OPEN and not psk:
        raise ValueError('A secured service needs a key')
    security = encode_security(99, fields, psk)
    return [add_wlan, private_element(99, security, OBSERVED_VENDOR_FIELD, 99)]


def _ipv4_octets(text):
    """Turn `192.168.99.9` into its four bytes, rejecting anything else."""
    parts = str(text).split('.')
    if len(parts) != 4:
        raise ValueError('radius ip must be four decimal octets')
    try:
        octets = bytes(int(part, 10) for part in parts)
    except ValueError:
        raise ValueError('radius ip must be decimal octets') from None
    if any(octet > 255 for octet in octets):
        raise ValueError('radius ip octet out of range')
    return octets


class Controller:
    """One AC identity, one state record per peer address."""

    def __init__(self, ac_name='openac', control_ipv4=None, vendor_field=OBSERVED_VENDOR_FIELD,
                 vendor_type=0, allow_plaintext_control=False, wlan_config=None,
                 discovery_template=None, private_key=None, certificate=None,
                 config_template=None, join_template=None, status_template=None,
                 wlan_encoding='vendor', radio_config=None, roam_control=None,
                 system_config=None, ac_mac=None, wlan_remove=None,
                 vendor_status=False, config_checksum=None):
        self.ac_name = ac_name
        self.control_ipv4 = control_ipv4
        self.vendor_field = vendor_field
        self.vendor_type = vendor_type
        self.allow_plaintext_control = allow_plaintext_control
        self.wlan_config = list(wlan_config or [])
        self.wlan_remove = list(wlan_remove or [])
        self.vendor_status = bool(vendor_status)
        self.config_checksum = config_checksum
        self.discovery_template = None if discovery_template is None else bytes(discovery_template)
        self.config_template = [bytes(message) for message in config_template or []]
        self.join_template = None if join_template is None else bytes(join_template)
        self.status_template = None if status_template is None else bytes(status_template)
        self.wlan_encoding = wlan_encoding
        self.private_key = private_key
        self.certificate = None if certificate is None else bytes(certificate)
        self.peers = {}
        self.tx_sequence = 0
        self.dtls_key = private_key
        self.dtls_sessions = {}
        self._wlan_sent = set()
        self._wlan_queue = {}
        self._radio_queue = {}
        self._radio_drained = set()
        self._wlan_drained = set()
        self._template_queue = {}
        self.radio_config = list(radio_config or [])
        self.roam_control = roam_control
        self._roam_sent = set()
        self.system_config = system_config
        self._system_queue = {}
        self.ac_mac = ac_mac
        if ac_mac and join_template is not None and not config_template:
            self.join_template = system_push.patch_join_response(join_template, ac_mac)
        self.clients = clients.ClientTable()
        self.ap_wlans = {}

    def dtls_session(self, peer):
        """Per-peer DTLS 1.0 session, created with a lazily generated key."""
        session = self.dtls_sessions.get(peer)
        if session is None:
            if self.dtls_key is None:
                self.dtls_key = crypto.RsaKey.generate(2048)
            name = self.ac_name if isinstance(self.ac_name, str) else 'openac'
            session = dtls.DtlsServer(self.dtls_key, name, certificate=self.certificate)
            self.dtls_sessions[peer] = session
        return session

    def peer(self, peer):
        return self.peers.setdefault(peer, dict(state='new', requests=0, last_sequence=None))

    def next_sequence(self):
        self.tx_sequence = (self.tx_sequence + 1) & 0xff
        return self.tx_sequence

    def _join_response(self, sequence):
        """RFC 5415 6.2: Result Code, AC Descriptor and AC Name are mandatory.

        The AP's own parser reads Result Code (33), AC Descriptor (1) and
        AC Name (4) here, and ignores Session ID (35), so nothing else is sent.
        A recorded vendor Join Response replaces it with `--join-template`; that
        one also carries the two IEEE 802.11 WTP radio information elements,
        which is where an AC tells the AP which radios it may run.
        """
        if self.join_template is not None:
            reply = bytearray(self.join_template)
            reply[JOIN_TEMPLATE_SEQUENCE] = sequence & 0xff
            return bytes(reply)
        elements = (result_code_element(RESULT_SUCCESS)
                    + ac_descriptor_element()
                    + ac_name_element(self.ac_name))
        return capwap.encode_control(capwap.MSG_JOIN_RESPONSE, sequence, elements,
                                     vendor_length=True)

    def _change_state_response(self, sequence):
        """Change State Event Response (type 12) with the vendor length quirk.

        CWParseChangeStateEventResponseMessage (0xa72b4) requires message type
        12, an echoed sequence number and a declared element length of exactly
        3, with no elements behind it. The vendor AC reaches that by writing
        element_bytes + 3, which is why an empty block is encoded as 3 and not
        as 0. The datagram is therefore the header plus the control header and
        nothing else.
        """
        return (capwap.encode_header()
                + struct.pack('!IBHB', capwap.MSG_CHANGE_STATE_RESPONSE,
                              sequence, capwap.VENDOR_LENGTH_SKEW, 0))

    def _config_status_response(self, sequence):
        """Configuration Status Response (type 6) shaped for this AP.

        CWParseConfigureResponseMessage (0xa6600) raises on any element type
        outside {2,3,12,16,23,32,37,40}, and CWBindingCheckType (0xb8864) only
        claims 1024..2047. Result Code (33) is therefore rejected here, even
        though RFC 5415 makes it mandatory, so the response carries Idle
        Timeout instead. An empty element block also breaks the parser: it
        subtracts 3 from the length and would then read past the buffer.
        """
        if self.status_template is not None:
            reply = bytearray(self.status_template)
            reply[JOIN_TEMPLATE_SEQUENCE] = sequence & 0xff
            return bytes(reply)
        if self.vendor_status:
            block = system_push.status_response(self.control_ipv4)
            return capwap.encode_control(capwap.MSG_CONFIG_STATUS_RESPONSE, sequence,
                                         block, vendor_length=True)
        return capwap.encode_control(capwap.MSG_CONFIG_STATUS_RESPONSE, sequence,
                                     idle_timeout_element(), vendor_length=True)

    def _discovery_response(self, sequence):
        if self.discovery_template is not None:
            return self._templated_discovery_response(sequence)
        # Order follows what the AP parses: descriptor, name, then control address.
        elements = ac_descriptor_element() + ac_name_element(self.ac_name)
        if self.control_ipv4 is not None:
            elements += control_ipv4_element(self.control_ipv4)
        return capwap.encode_control(capwap.MSG_DISCOVERY_RESPONSE, sequence, elements,
                                     vendor_length=True)

    def _templated_discovery_response(self, sequence):
        """Answer Discovery with recorded vendor bytes, patching only the sequence.

        A real AP may insist on elements this AC does not produce yet, so an
        experiment can start from the vendor AC's own response and still run
        our DTLS and state machine behind it. The template is validated as a
        Discovery Response before it is used.
        """
        template = bytearray(self.discovery_template)
        parsed = capwap.decode_control(bytes(template))
        if parsed['msg_type'] != capwap.MSG_DISCOVERY_RESPONSE:
            raise ValueError('Recorded template is not a Discovery Response')
        template[12] = sequence & 0xff
        return bytes(template)

    def handle(self, datagram, peer, trusted=False):
        """Handle one CAPWAP control message; return the reply to send, or None.

        `trusted` marks a message that arrived inside the DTLS channel, which
        RFC 5415 requires for everything but Discovery. Raises ValueError for
        malformed input; DTLS records must be decrypted by the caller first.
        """
        if trusted:
            # A decrypted message keeps the vendor's inner header, whose type
            # bit still says DTLS; restore it to a clear-text control message.
            datagram = capwap.as_control(bytes(datagram))
        if capwap.classify(datagram) != 'clear' and not trusted:
            raise ValueError('DTLS datagrams require a DTLS server')

        message = capwap.decode_control(datagram)
        record = self.peer(peer)
        record['requests'] += 1
        record['last_sequence'] = message['sequence']
        msg_type = message['msg_type']

        if msg_type == capwap.MSG_DISCOVERY_REQUEST:
            record['state'] = STATE_DISCOVERED
            return self._discovery_response(message['sequence'])

        if not trusted and not self.allow_plaintext_control:
            # RFC 5415 4.1: drop every clear text control message except Discovery.
            return None

        sequence = message['sequence']
        if msg_type == capwap.MSG_JOIN_REQUEST:
            record['state'] = STATE_JOINED
            record['mac'] = join_request_mac(message) or record.get('mac')
            return self._join_response(sequence)
        if msg_type == capwap.MSG_CONFIG_STATUS_REQUEST:
            record['state'] = STATE_CONFIGURED
            return self._config_status_response(sequence)
        if msg_type == capwap.MSG_CHANGE_STATE_REQUEST:
            record['state'] = STATE_RUN
            return self._change_state_response(sequence)
        if msg_type == capwap.MSG_WTP_EVENT_REQUEST:
            self._reply_before_result = False
            replies = self._record_client_events(message, peer)
            # The vendor puts the result code last when it answers the config
            # checksum, and first when it answers an association report.
            elements = (replies + result_code_element(RESULT_SUCCESS)
                        if self._reply_before_result
                        else result_code_element(RESULT_SUCCESS) + replies)
            return capwap.encode_control(capwap.MSG_WTP_EVENT_RESPONSE, sequence,
                                         elements, vendor_length=True)
        if msg_type == capwap.MSG_ECHO_REQUEST:
            return capwap.encode_control(capwap.MSG_ECHO_RESPONSE, sequence,
                                         vendor_length=True)
        if msg_type == capwap.MSG_RESET_REQUEST:
            return capwap.encode_control(capwap.MSG_RESET_RESPONSE, sequence,
                                         result_code_element(RESULT_SUCCESS),
                                         vendor_length=True)
        if msg_type == capwap.MSG_IMAGE_DATA_REQUEST:
            return capwap.encode_control(capwap.MSG_IMAGE_DATA_RESPONSE, sequence,
                                         result_code_element(RESULT_SUCCESS),
                                         vendor_length=True)
        if msg_type == VENDOR_WLAN_ACK_TYPE:
            record['wlan_acks'] = (record.get('wlan_acks') or [])[-7:] + [
                self._decode_wlan_ack(message)]
            return None
        if msg_type % 2 == 1:
            return capwap.encode_control(msg_type + 1, sequence,
                                         result_code_element(RESULT_UNRECOGNIZED_REQUEST),
                                         vendor_length=True)
        return None

    def _decode_wlan_ack(self, message):
        """Read the AP's answer to an ADD_WLAN: result code and echoed service.

        The AP repeats the service it acted on ? element 1024 for an add and
        1027 for a removal ? so the pair says which service the code is about.
        """
        ack = dict(sequence=message['sequence'], result=None,
                   service=None, elements=[])
        for kind, value in message['elements']:
            ack['elements'].append([kind, len(value)])
            if kind == 33 and len(value) == 4:
                ack['result'] = int.from_bytes(value, 'big')
            elif kind in (1024, 1027) and len(value) >= 2:
                ack['service'] = [value[0], value[1],
                                  'add' if kind == 1024 else 'delete']
        return ack

    def _record_client_events(self, message, peer):
        """Feed the client-related private elements of a WTP Event Request.

        The AP pushes association, deassociation and address reports one element
        at a time; the AC's own client list is built from exactly these, which
        is where its RSSI column comes from.
        """
        replies = b''
        for kind, value in message.get('elements', []):
            if kind != VENDOR_ELEMENT_TYPE:
                continue
            raw = struct.pack('!HH', kind, len(value)) + bytes(value)
            try:
                element = vendor_codec.decode_element(raw)
            except ValueError:
                continue
            if element.private_type == clients.PRIVATE_STA_ASSOC:
                # The vendor AC answers every association report with private 4,
                # the same payload with the RSSI zeroed.
                try:
                    body = clients.association_response(element.payload)
                except ValueError:
                    body = None
                if body is not None:
                    replies += radio.vendor_element(clients.PRIVATE_STA_ASSOC_RES,
                                                   body, vendor_type=4)
            if element.private_type == CONFIG_CHECKSUM:
                # The AP reports the checksum of the configuration it holds
                # right after it reaches Run, and the vendor AC answers with
                # private 133 `cfg_check_rslt` carrying a single 0x01 before it
                # pushes anything. Without this answer a stand-in AC never gets
                # an AP to apply a radio configuration.
                self.config_check_replies = getattr(self, 'config_check_replies', 0) + 1
                replies += radio.vendor_element(CONFIG_CHECK_RESULT, b'\x01')
                self._reply_before_result = True
                continue
            if element.private_type == clients.PRIVATE_STA_STAT:
                # The AP sends its whole client table in one element, so a
                # client that is not re-associating still gets a fresh RSSI.
                try:
                    self.clients.apply_statistics(element.payload)
                except ValueError:
                    continue
                continue
            if element.private_type == wlan_module.WLAN_LIST:
                # The AP reports the SSIDs it is serving, which is the only
                # closed-loop check that a push actually reached the air.
                try:
                    self._record_wlan_list(peer[0], element.payload)
                except ValueError:
                    continue
                continue
            if element.private_type not in clients.CLIENT_EVENT_TYPES:
                continue
            try:
                self.clients.apply(element.private_type, element.payload, ap=peer[0])
            except ValueError:
                continue
        return replies

    def _record_wlan_list(self, ap, payload):
        """Remember the SSIDs an AP says it is serving, per radio."""
        decoded = decode_wlan_list(payload)
        entries = []
        for entry in decoded['entries']:
            raw = bytes.fromhex(entry['ssid_hex'])
            entries.append(dict(radio_id=entry['radio_id'],
                                ssid=raw.split(b'\0')[0].decode('utf-8', 'replace')))
        self.ap_wlans[ap] = entries
        return entries

    def wlan_summary(self):
        """What each AP reports serving; the closed-loop check on a push."""
        return {ap: list(entries) for ap, entries in self.ap_wlans.items()}

    def ap_mac(self, peer):
        """The AP's own MAC, read out of the WTP Board Data in its Join Request."""
        return self.peer(peer).get('mac')

    def _defence_overrides(self, peer):
        """The per-AP half of a system push, keyed by the AP's MAC.

        The two traffic defences are bindings rather than settings: the vendor
        sends each AP the servers bound to that AP, so the same table produces a
        different private 71/72 per AP. `defences` in the system config maps a
        MAC to the fields for it, with `*` as the fallback.
        """
        defences = (self.system_config or {}).get('defences')
        if not defences:
            return {}
        mac = self.ap_mac(peer)
        found = defences.get(mac) if mac else None
        return dict(found or defences.get('*') or {})

    def _system_buckets(self, peer):
        if self.system_config is None:
            return [], [], []
        if peer not in self._system_queue:
            overrides = dict(self.system_config or {})
            overrides.pop('defences', None)
            overrides.update(self._defence_overrides(peer))
            before_radio, before_wlan, after_wlan = system_push.phases(**overrides)
            first = [[element] for element in before_radio]
            if self.control_ipv4 is not None:
                # The vendor's first update carries the AC's own addresses.
                first.insert(0, system_push.address_elements(self.control_ipv4))
            self._system_queue[peer] = (first,
                                        [[element] for element in before_wlan],
                                        [[element] for element in after_wlan])
        return self._system_queue[peer]

    def system_update(self, peer, phase=0):
        """One system element, in the burst the vendor puts it in.

        The recorded adoption sends the pairing and small system payloads
        before the radios, the two traffic defences just after them, and the
        portal/session synchronisation only after the services. Sending the
        later payloads first is what made an accepted ADD_WLAN never reach
        the air.
        """
        if self.system_config is None:
            return None
        if self.peer(peer)['state'] != STATE_RUN:
            return None
        before_radio, before_wlan, after_wlan = self._system_buckets(peer)
        if phase == 0:
            queue = before_radio
        elif phase == 1:
            if before_radio or (self.radio_config and peer not in self._radio_drained):
                return None
            queue = before_wlan
        else:
            if (before_radio or before_wlan
                    or (self.radio_config and peer not in self._radio_drained)
                    or (self.wlan_config and peer not in self._wlan_drained)):
                return None
            queue = after_wlan
        if not queue:
            return None
        return self.configuration_update(queue.pop(0))

    def radio_update(self, peer):
        """Per-radio configuration, one message per radio, after the peer is in Run.

        `wlan_update()` alone is not enough: an AP acknowledges an ADD_WLAN but
        only brings the BSS up once the per-radio block has arrived. The vendor
        AC sends one Configuration Update per radio, so this drains its queue one
        message at a time rather than batching several radios together.
        """
        if not self.radio_config:
            return None
        if self.peer(peer)['state'] != STATE_RUN:
            return None
        before_radio, _before_wlan, _after_wlan = self._system_buckets(peer)
        if before_radio:
            # The vendor sends the first system burst before the radios.
            return None
        queue = self._radio_queue.setdefault(peer, list(self.radio_config))
        if not queue:
            return None
        message = self.configuration_update(radio.radio_config(**queue.pop(0)))
        if not queue:
            self._radio_drained.add(peer)
        return message

    def roam_update(self, peer):
        """The roaming control block, once, after the radio configuration.

        The vendor AC sends private 87 in its own Configuration Update Request,
        separate from the per-radio block, and addressed to each AP.
        """
        if self.roam_control is None or peer in self._roam_sent:
            return None
        if self.peer(peer)['state'] != STATE_RUN:
            return None
        if self._radio_queue.get(peer):
            return None
        self._roam_sent.add(peer)
        return self.configuration_update([roam.roaming_control(**self.roam_control)])

    def _wlan_steps(self):
        """The vendor's service-add sequence: ADD_WLAN, bandwidth control, keys.

        In the recorded capture the AC adds the service to one radio, follows
        it with the private-69 bandwidth control for that pair, and, when the
        service has a key, with the private-192 extension; then it repeats the
        three for the next radio. Element 1024 alone is acknowledged and leaves
        no BSS behind.
        """
        radios = [entry.get('radio_id', 1) for entry in self.radio_config] or [1, 2]
        steps = []
        for wlan in self.wlan_config:
            secured = bool(wlan.get('encryption', WLAN_ENCRYPTION_WPA_WPA2))
            for radio_id in radios:
                steps.append(('add', wlan, radio_id))
                steps.append(('bandwidth', radio_id, wlan['wlan_id'],
                              wlan.get('uplink', 0), wlan.get('downlink', 0)))
                if secured:
                    steps.append(('extension', radio_id, wlan['wlan_id']))
            if self.config_checksum:
                # The vendor closes each service with private 65 before moving
                # on to the next one, not only at the end of the batch.
                steps.append(('checksum', self.config_checksum))
        # Removals come last: the AP's own service list is the only evidence a
        # delete worked, and it can only show that after the add that put the
        # service there in the first place.
        steps.extend(('remove', radio_id, wlan_id) for radio_id, wlan_id in self.wlan_remove)
        if self.config_checksum:
            # The vendor sends private 65 right after a batch of removals, and
            # nothing else follows - so it is the only candidate for whatever
            # makes the AP commit the new service set.
            steps.append(('checksum', self.config_checksum))
        return steps

    def wlan_update(self, peer):
        """Next Configuration Update Request owed to this peer.

        Only offered after the AP reached the Run state, which is the point in
        RFC 5415 where the AC starts pushing configuration. A recorded template
        (from a capture of the vendor AC) is replayed one message at a time so
        the AP's own responses pace the conversation; otherwise the configured
        WLAN is pushed once. Returns None when there is nothing left to send.
        """
        if self.peer(peer)['state'] != STATE_RUN:
            return None
        if self.system_config is not None:
            before_radio, before_wlan, _after_wlan = self._system_buckets(peer)
            if before_radio or before_wlan:
                return None
        if self._radio_queue.get(peer):
            # The per-radio block has to land first or the AP acknowledges the
            # WLAN and never brings the BSS up.
            return None
        if self.config_template:
            queue = self._template_queue.setdefault(peer, list(self.config_template))
            return queue.pop(0) if queue else None
        if not self.wlan_config and not self.wlan_remove:
            return None
        if self.wlan_encoding == 'vendor':
            # The vendor sends one ADD_WLAN per message and follows each with a
            # per-service bandwidth-control update; the AP's answers pace it.
            queue = self._wlan_queue.setdefault(peer, self._wlan_steps())
            if not queue:
                self._wlan_drained.add(peer)
                return None
            step = queue.pop(0)
            if not queue:
                self._wlan_drained.add(peer)
            if step[0] == 'add':
                _, wlan, radio_id = step
                elements = vendor_wlan_elements(
                    radio_id, wlan['wlan_id'], wlan.get('ssid', b''),
                    wlan.get('psk', b''),
                    encryption=wlan.get('encryption', WLAN_ENCRYPTION_WPA_WPA2),
                    vlan_candidate=wlan.get('vlan', VENDOR_VLAN),
                    hidden=bool(wlan.get('hidden')),
                    radius=wlan.get('radius'))
                return capwap.encode_control(
                    VENDOR_WLAN_MESSAGE_TYPE, self.next_sequence(),
                    b''.join(bytes(element) for element in elements),
                    vendor_length=True, **VENDOR_WLAN_HEADER)
            if step[0] == 'checksum':
                value = bytes(step[1])
                if len(value) != 16:
                    raise ValueError('The configuration checksum is 16 bytes')
                return self.configuration_update(
                    [private_element(CONFIG_CHECKSUM, value, 0, 0)], **VENDOR_WLAN_HEADER)
            if step[0] == 'remove':
                _, radio_id, wlan_id = step
                return capwap.encode_control(
                    VENDOR_WLAN_MESSAGE_TYPE, self.next_sequence(),
                    capwap.encode_element(1027, encode_wlan_removal(radio_id, wlan_id)),
                    vendor_length=True, **VENDOR_WLAN_HEADER)
            if step[0] == 'bandwidth':
                _, radio_id, wlan_id, uplink, downlink = step
                # Off is 1, on is 2: the AC's own two services carry 1 with zero
                # limits, and a limited service carries 2 with the kbps values.
                enabled = 2 if uplink or downlink else 1
                return self.configuration_update(
                    [private_element(BANDWIDTH_CONTROL,
                                     encode_bandwidth_control(radio_id, wlan_id,
                                                              enabled=enabled,
                                                              uplink=uplink,
                                                              downlink=downlink),
                                     OBSERVED_VENDOR_FIELD, BANDWIDTH_CONTROL)],
                    **VENDOR_WLAN_HEADER)
            _, radio_id, wlan_id = step
            # Unlike private 69 and 99, this one carries zero in both vendor
            # header words, which is how the capture spells it.
            return self.configuration_update(
                [private_element(CONFIG_EXTENSION,
                                 encode_config_extension(radio_id, wlan_id), 0, 0)],
                **VENDOR_WLAN_HEADER)
        if peer in self._wlan_sent:
            return None
        self._wlan_sent.add(peer)
        return self.configuration_update(self.wlan_elements(self.wlan_config))

    # --- AC-initiated configuration -------------------------------------

    def configuration_update(self, elements, sequence=None, **header):
        """Wrap a message element block in a Configuration Update Request.

        `elements` is a sequence: passing a bare `bytes` would be read as
        individual octets and each would become that many zero bytes, which is
        how a service's bandwidth control silently went out as 423 zeros.
        """
        if isinstance(elements, (bytes, bytearray, memoryview)):
            raise TypeError('configuration_update takes a sequence of elements')
        block = b''.join(bytes(element) for element in elements)
        if sequence is None:
            sequence = self.next_sequence()
        return capwap.encode_control(capwap.MSG_CONFIG_UPDATE_REQUEST, sequence, block,
                                     vendor_length=True, **header)

    def wlan_elements(self, wlans, radio=None, allow_batch=False):
        """Build the element block for a WLAN push.

        Each entry accepts radio_id, wlan_id, ssid, capability, key,
        suppress_ssid and an optional security dict with private_type,
        fields and secret. Every element is checked against the length range
        recorded in elements.py, which is where a vendor parser would drop it.

        The static evidence only shows one WLAN per request, so several
        entries still require allow_batch=True: the AC300 registry proves a
        type-30 list holds 48 entries and element 1024 up to 2048 bytes, but
        it does not prove the AP accepts a batched push.
        """
        wlans = list(wlans)
        if len(wlans) > 1 and not allow_batch:
            raise ValueError('One WLAN per request; batching is not verified')
        block = []
        if radio is not None:
            block.append(radio_element(vendor_field=self.vendor_field,
                                       vendor_type=self.vendor_type, **radio))
        for wlan in wlans:
            fields = add_wlan_fields(
                wlan.get('radio_id', 1), wlan['wlan_id'], wlan.get('ssid', b''),
                capability=wlan.get('capability', 0),
                suppress_ssid=wlan.get('suppress_ssid', 0))
            block.append(add_wlan_element(fields, wlan.get('key', b''),
                                          self.vendor_field, self.vendor_type))
            security = wlan.get('security')
            if security:
                block.append(security_element(security['private_type'],
                                              security['fields'],
                                              security.get('secret', b''),
                                              self.vendor_field, self.vendor_type))
        return block
