import pathlib
import socket
import struct
import subprocess
import sys
import unittest

from openac_research import capwap
from openac_research.ac_service import handle_datagram, serve
from openac_research.controller import (Controller, add_wlan_element, add_wlan_fields,
                                        ac_descriptor_element, ac_name_element,
                                        psk_security_fields, security_element)
from openac_research.vendor_codec import (OBSERVED_VENDOR_FIELD, VendorElement,
                                         decode_element, encode_element as encode_vendor)
from openac_research.controller import vendor_wlan_elements
from openac_research.wlan import encode_add_wlan

ROOT = pathlib.Path(__file__).resolve().parents[1]
PEER = ('192.0.2.10', 5246)


def discovery_request(sequence=1, discovery_type=0):
    return (bytes.fromhex('0010000000000000')
            + struct.pack('!IBHB', capwap.MSG_DISCOVERY_REQUEST, sequence, 5, 0)
            + struct.pack('!HHB', capwap.EL_DISCOVERY_TYPE, 1, discovery_type))


class HeaderTests(unittest.TestCase):
    def test_fixed_header_matches_explicit_vector(self):
        self.assertEqual(capwap.encode_header(), bytes.fromhex('0010 0000 0000 0000'))
        self.assertEqual(capwap.decode_header(bytes.fromhex('0010 0000 0000 0000')),
                         dict(version=0, payload_type=0, hlen=2, header_bytes=8, rid=0,
                              wbid=0, t=0, f=0, l=0, w=0, m=0, k=0, flags=0,
                              fragment_id=0, fragment_offset=0))

    def test_all_header_fields_roundtrip_with_explicit_value(self):
        # hlen 3 because the M bit announces a four-byte Radio MAC header,
        # which the caller appends after the fixed eight bytes.
        raw = capwap.encode_header(rid=17, wbid=1, t=1, f=1, l=0, w=0, m=1, k=0,
                                   flags=5, fragment_id=0x1234, fragment_offset=0x1abc,
                                   hlen=3) + bytes.fromhex('aabbccdd')
        self.assertEqual(raw.hex(), '001c43951234d5e0aabbccdd')
        fields = capwap.decode_header(raw)
        self.assertEqual((fields['rid'], fields['wbid'], fields['t'], fields['m']),
                         (17, 1, 1, 1))
        self.assertEqual((fields['fragment_id'], fields['fragment_offset']), (0x1234, 0x1abc))
        self.assertEqual(fields['header_bytes'], 12)

    def test_header_rejects_out_of_range_and_short_fields(self):
        for keyword, value in [('rid', 32), ('wbid', 32), ('hlen', 1), ('hlen', 32),
                               ('fragment_offset', 0x2000), ('fragment_id', 65536),
                               ('flags', 8), ('t', 2)]:
            with self.subTest(keyword=keyword), self.assertRaises(ValueError):
                capwap.encode_header(**{keyword: value})
        for raw in (bytes(7), bytes.fromhex('0010 0000 0000 0000')[:7],
                    bytes.fromhex('0008 0000 0000 0000')):
            with self.assertRaises(ValueError):
                capwap.decode_header(raw)

    def test_optional_headers_and_element_lengths_are_bounded(self):
        with self.assertRaises(ValueError):
            capwap.encode_header(m=1)
        with self.assertRaises(ValueError):
            capwap.encode_header(w=1)
        self.assertEqual(len(capwap.encode_header(m=1, hlen=3)), 8)
        hdr = capwap.decode_header(capwap.encode_header(m=1, hlen=3) + bytes(4))
        self.assertEqual((hdr['m'], hdr['hlen'], hdr['header_bytes']), (1, 3, 12))
        with self.assertRaises(ValueError):
            capwap.encode_element(1, b'x' * 65536)
        with self.assertRaises(ValueError):
            capwap.encode_element(65536, b'')
        with self.assertRaises(ValueError):
            capwap.encode_element(1, 'not bytes')

    def test_dtls_prefixed_bits_are_the_rfc_header_not_a_vendor_field(self):
        self.assertEqual(capwap.DTLS_HEADER, bytes.fromhex('01000000'))
        self.assertEqual(capwap.wrap_dtls(b'\x16\xfe\xff\x00'), bytes.fromhex('01000000') + b'\x16\xfe\xff\x00')
        self.assertEqual(capwap.unwrap_dtls(bytes.fromhex('01000000') + b'\x16\xfe\xff'), b'\x16\xfe\xff')
        self.assertEqual(capwap.classify(bytes.fromhex('01000000') + b'\x16'), 'dtls')
        self.assertEqual(capwap.classify(bytes.fromhex('00100000000000000000000100')), 'clear')
        # An empty datagram, an unknown payload type and a future version are
        # all unusable; a two-byte DTLS datagram still classifies from its head.
        for bad in (b'', bytes.fromhex('02'), bytes.fromhex('11')):
            with self.assertRaises(ValueError):
                capwap.classify(bad)
        with self.assertRaises(ValueError):
            capwap.unwrap_dtls(bytes.fromhex('00000000'))
        with self.assertRaises(ValueError):
            capwap.unwrap_dtls(b'\x01')


class ControlMessageTests(unittest.TestCase):
    def test_discovery_request_vector_parses(self):
        message = capwap.decode_control(discovery_request(sequence=0x2a))
        self.assertEqual(message['message'], 'Discovery Request')
        self.assertEqual(message['sequence'], 0x2a)
        self.assertEqual(message['header']['header_bytes'], 8)
        self.assertEqual(message['elements'], [(capwap.EL_DISCOVERY_TYPE, b'\x00')])
        self.assertEqual(message['trailing_bytes'], 0)

    def test_captured_discovery_request_uses_the_vendor_length_skew(self):
        # Captured from a TL-7AP5100HC-PoE/DC (software 1.0.18) on a TL-AC100
        # network: the control header declares 488 for 485 element bytes. The
        # only change to the bytes is the WTP MAC, replaced with 02:00:00:00:00:01.
        raw = bytes.fromhex(
            '0010430000000000000000010201e80000140001020026002a12345678000000'
            '040f7f1131000100103030303030323030303030303030303100040006020000'
            '0000010027003402020101000012345678000000040001000012345678000100'
            '0e00010000001207e903110000a8b812345678000200040012d688002900010e'
            '041800050100000000041800050200000000002c0001000025000e1234567800'
            '00000000040001000100250022123456780000001a0018000000000000000000'
            '00000000000000000000000000000000250107123456780000005100fd010001'
            '000f7f11310000000000000009011c544c2d3741503531303048432d506f452f'
            '4443e69893e5b195e78988080101092042353436313043333631423446303836'
            '453542313346363635434146434437330a0e4345494c494e474d4f554e544150'
            '0c01010d0100100101072d000b00000102000702020100030200180402000305'
            '0200180a01011501011001021101021201011304314630300760010e00000102'
            '0007020201000302001b040200050502001b0601010a0101090101150101072b'
            '33362c34302c34342c34382c35322c35362c36302c36342c3134392c3135332c'
            '3135372c3136312c313635100103110103120101130431463030002500171234'
            '567800000076000d00010010000700020000000001')
        self.assertEqual(len(raw), 501)
        message = capwap.decode_control(raw)
        self.assertEqual((message['msg_type'], message['sequence']), (1, 2))
        self.assertEqual(len(message['elements']), 11)
        self.assertEqual(message['elements'][0], (capwap.EL_DISCOVERY_TYPE, b'\x02'))
        self.assertEqual([kind for kind, _ in message['elements']].count(capwap.EL_VENDOR_PAYLOAD), 4)
        self.assertEqual(message['trailing_bytes'], 0)
        # The same bytes declared without the skew parse identically, and a
        # datagram one byte short of the skew is still rejected.
        rfc_shaped = raw[:13] + struct.pack('!H', len(raw) - 16) + raw[15:]
        self.assertEqual(capwap.decode_control(rfc_shaped)['elements'], message['elements'])
        with self.assertRaises(ValueError):
            capwap.decode_control(raw[:-1])
        with self.assertRaises(ValueError):
            capwap.decode_control(raw + b'\x00')

    def test_vendor_length_encoding_roundtrips(self):
        block = capwap.encode_element(capwap.EL_AC_NAME, b'OpenAC')
        raw = capwap.encode_control(capwap.MSG_DISCOVERY_RESPONSE, 1, block, vendor_length=True)
        self.assertEqual(raw[13:15], struct.pack('!H', len(block) + capwap.VENDOR_LENGTH_SKEW))
        message = capwap.decode_control(raw)
        self.assertEqual(message['elements'], [(capwap.EL_AC_NAME, b'OpenAC')])
        self.assertEqual(message['trailing_bytes'], 0)
        # An empty block is still declared as 3, exactly as the vendor writes it.
        empty = capwap.encode_control(capwap.MSG_ECHO_RESPONSE, 1, vendor_length=True)
        self.assertEqual(empty[13:15], b'\x00\x03')
        self.assertEqual(capwap.decode_control(empty)['elements'], [])

    def test_trailing_bytes_are_strict_by_default(self):
        raw = discovery_request() + b'\x00\x00'
        with self.assertRaises(ValueError):
            capwap.decode_control(raw)
        self.assertEqual(capwap.decode_control(raw, strict=False)['trailing_bytes'], 2)

    def test_truncations_and_element_overruns_are_rejected(self):
        raw = discovery_request()
        for length in range(len(raw)):
            with self.subTest(length=length), self.assertRaises(ValueError):
                capwap.decode_control(raw[:length])
        overrun = (bytes.fromhex('0010000000000000')
                   + struct.pack('!IBHB', capwap.MSG_DISCOVERY_REQUEST, 1, 4, 0)
                   + struct.pack('!HH', capwap.EL_DISCOVERY_TYPE, 5))
        with self.assertRaises(ValueError):
            capwap.decode_control(overrun)

    def test_batched_control_messages_are_split_back_to_back(self):
        # A peer may put several messages in one DTLS record.
        blob = (capwap.encode_control(capwap.MSG_JOIN_REQUEST, 1)
                + capwap.encode_control(capwap.MSG_CONFIG_STATUS_REQUEST, 2)
                + capwap.encode_control(capwap.MSG_CHANGE_STATE_REQUEST, 3))
        parts = capwap.split_control_messages(blob)
        self.assertEqual([message['msg_type'] for message, _ in parts], [3, 5, 11])
        self.assertEqual(b''.join(raw for _, raw in parts), blob)

    def test_dtls_datagram_is_not_parsed_as_control(self):
        with self.assertRaises(ValueError):
            capwap.decode_control(capwap.wrap_dtls(bytes.fromhex('16feff00')))


class ControllerTests(unittest.TestCase):
    def test_element_numbers_match_the_rfc_assignments(self):
        # RFC 5415 "Type: N for ..." in 4.6.x. The AP's own dispatcher parses
        # exactly 1, 4, 5, 10, 11, 33 and 37 in a Discovery Response.
        self.assertEqual(capwap.EL_AC_DESCRIPTOR, 1)              # 4.6.1
        self.assertEqual(capwap.EL_AC_NAME, 4)                    # 4.6.4
        self.assertEqual(capwap.EL_AC_NAME_WITH_PRIORITY, 5)      # 4.6.5
        self.assertEqual(capwap.EL_CAPWAP_CONTROL_IPV4, 10)       # 4.6.9
        self.assertEqual(capwap.EL_CAPWAP_CONTROL_IPV6, 11)       # 4.6.10
        self.assertEqual(capwap.EL_DISCOVERY_TYPE, 20)            # 4.6.21
        self.assertEqual(capwap.EL_RESULT_CODE, 33)               # 4.6.35
        self.assertEqual(capwap.EL_VENDOR_PAYLOAD, 37)            # 4.6.39

    def test_discovery_response_matches_explicit_vector(self):
        controller = Controller(ac_name='openac')
        reply = controller.handle(discovery_request(sequence=7), PEER)
        # AC Descriptor (1) with clear text data channel policy, then AC Name (4);
        # the declared length is element_bytes + 3, as the vendor writes it.
        self.assertEqual(reply.hex(),
                         '0010000000000000' '00000002' '07' '001d' '00'
                         '0001' '000c' '00000000' '00000000' '00' '00' '00' '40'
                         '0004' '0006' '6f70656e6163')
        self.assertEqual(controller.peer(PEER)['state'], 'discovered')

    def test_ac_descriptor_fields_are_encoded_where_the_rfc_puts_them(self):
        element = capwap.decode_elements(
            ac_descriptor_element(stations=3, limit=200, active_wtps=1, max_wtps=16,
                                  security=0x02, rmac_field=4, reserved1=0,
                                  dtls_policy=capwap.DTLS_POLICY_DTLS))
        self.assertEqual(element[0][0], 1)
        self.assertEqual(element[0][1].hex(), '0003' '00c8' '0001' '0010' '02' '04' '00' '20')

    def test_templated_discovery_response_patches_only_the_sequence(self):
        elements = ac_descriptor_element() + ac_name_element('vendor')
        template = (capwap.encode_header()
                    + struct.pack('!IBHB', capwap.MSG_DISCOVERY_RESPONSE, 9,
                                  len(elements) + capwap.VENDOR_LENGTH_SKEW, 0)
                    + elements)
        controller = Controller(discovery_template=template)
        reply = controller.handle(discovery_request(sequence=0x42), PEER)
        self.assertEqual(reply, template[:12] + b'\x42' + template[13:])
        message = capwap.decode_control(reply)
        self.assertEqual((message['msg_type'], message['sequence']),
                         (capwap.MSG_DISCOVERY_RESPONSE, 0x42))
        with self.assertRaises(ValueError):
            Controller(discovery_template=discovery_request()).handle(discovery_request(), PEER)
        with self.assertRaises(ValueError):
            Controller(discovery_template=b'\x00' * 8).handle(discovery_request(), PEER)

    def test_control_ipv4_is_advertised_when_configured(self):
        controller = Controller(ac_name='x', control_ipv4=b'\xc0\x00\x02\x01')
        message = capwap.decode_control(controller.handle(discovery_request(), PEER))
        types = [element_type for element_type, _ in message['elements']]
        self.assertEqual(types, [capwap.EL_AC_DESCRIPTOR, capwap.EL_AC_NAME,
                                 capwap.EL_CAPWAP_CONTROL_IPV4])

    def test_join_response_carries_the_three_mandatory_elements(self):
        # RFC 5415 6.2: Result Code, AC Descriptor and AC Name are mandatory,
        # and the AP's Join Response parser reads exactly those three.
        controller = Controller(ac_name='OpenAC')
        reply = controller.handle(capwap.encode_control(capwap.MSG_JOIN_REQUEST, 1),
                                  PEER, trusted=True)
        self.assertEqual(reply.hex(),
                         '0010000000000000' '00000004' '01' '0025' '00'
                         '0021' '0004' '00000000'
                         '0001' '000c' '00000000' '00000000' '00' '00' '00' '40'
                         '0004' '0006' '4f70656e4143')
        message = capwap.decode_control(reply)
        self.assertEqual([etype for etype, _ in message['elements']], [33, 1, 4])

    def test_join_response_keeps_the_sequence_number(self):
        controller = Controller()
        for sequence in (0, 1, 255):
            message = capwap.decode_control(
                controller.handle(capwap.encode_control(capwap.MSG_JOIN_REQUEST, sequence),
                                  PEER, trusted=True))
            with self.subTest(sequence=sequence):
                self.assertEqual(message['sequence'], sequence)

    def test_config_status_response_omits_result_code(self):
        # The AP raises on any element outside {2,3,12,16,23,32,37,40}, so the
        # mandatory RFC Result Code is replaced by Idle Timeout here.
        controller = Controller()
        reply = controller.handle(capwap.encode_control(capwap.MSG_CONFIG_STATUS_REQUEST, 2),
                                  PEER, trusted=True)
        self.assertEqual(reply.hex(),
                         '0010000000000000' '00000006' '02' '000b' '00'
                         '0017' '0004' '0000012c')
        message = capwap.decode_control(reply)
        self.assertEqual([etype for etype, _ in message['elements']], [23])
        self.assertNotIn(33, [etype for etype, _ in message['elements']])

    def test_change_state_response_declares_length_three_and_no_elements(self):
        # CWParseChangeStateEventResponseMessage requires len-3 == 0, so the
        # response is a bare header whose length field is 3.
        controller = Controller()
        reply = controller.handle(capwap.encode_control(capwap.MSG_CHANGE_STATE_REQUEST, 5),
                                  PEER, trusted=True)
        self.assertEqual(reply.hex(), '0010000000000000' '0000000c' '05' '0003' '00')
        self.assertEqual(len(reply), 16)
        self.assertEqual(controller.peer(PEER)['state'], 'run')

    def test_clear_text_control_other_than_discovery_is_dropped(self):
        controller = Controller()
        for msg_type in (capwap.MSG_JOIN_REQUEST, capwap.MSG_CONFIG_STATUS_REQUEST,
                         capwap.MSG_ECHO_REQUEST):
            raw = capwap.encode_control(msg_type, 1)
            with self.subTest(msg_type=msg_type):
                self.assertIsNone(controller.handle(raw, PEER))
        self.assertEqual(controller.peer(PEER)['requests'], 3)

    def test_lab_mode_runs_the_full_plaintext_state_machine(self):
        controller = Controller(allow_plaintext_control=True)
        steps = [(capwap.MSG_DISCOVERY_REQUEST, capwap.MSG_DISCOVERY_RESPONSE, 'discovered'),
                 (capwap.MSG_JOIN_REQUEST, capwap.MSG_JOIN_RESPONSE, 'joined'),
                 (capwap.MSG_CONFIG_STATUS_REQUEST, capwap.MSG_CONFIG_STATUS_RESPONSE, 'configured'),
                 (capwap.MSG_CHANGE_STATE_REQUEST, capwap.MSG_CHANGE_STATE_RESPONSE, 'run')]
        for index, (request, response, state) in enumerate(steps, start=1):
            reply = controller.handle(capwap.encode_control(request, index), PEER)
            if response == capwap.MSG_CHANGE_STATE_RESPONSE:
                # Declares element length 3 with no elements, so it cannot be
                # decoded as a normal element block; see the dedicated test.
                self.assertEqual(reply.hex(),
                                 '0010000000000000' '0000000c' '%02x' '0003' '00' % index)
            else:
                message = capwap.decode_control(reply)
                self.assertEqual(message['msg_type'], response)
                self.assertEqual(message['sequence'], index)
            self.assertEqual(controller.peer(PEER)['state'], state)
        echo = capwap.decode_control(controller.handle(
            capwap.encode_control(capwap.MSG_ECHO_REQUEST, 9), PEER))
        self.assertEqual((echo['msg_type'], echo['sequence'], echo['elements']),
                         (capwap.MSG_ECHO_RESPONSE, 9, []))

    def test_unknown_odd_request_gets_unrecognized_result_code(self):
        controller = Controller(allow_plaintext_control=True)
        message = capwap.decode_control(
            controller.handle(capwap.encode_control(101, 3), PEER))
        self.assertEqual(message['msg_type'], 102)
        self.assertEqual(message['elements'],
                         [(capwap.EL_RESULT_CODE, struct.pack('!I', 19))])
        self.assertIsNone(controller.handle(capwap.encode_control(102, 3), PEER))

    def test_controller_refuses_dtls_datagrams(self):
        controller = Controller()
        with self.assertRaises(ValueError):
            controller.handle(capwap.wrap_dtls(b'\x16\xfe\xff'), PEER)


class ConfigurationUpdateTests(unittest.TestCase):
    def elements(self):
        fields = add_wlan_fields(1, 2, b'Test')
        security = psk_security_fields(99, 1, 2, auth_type=2, encryption_algorithm=2,
                                       vlan_candidate=100, header_u8_6=1)
        return [add_wlan_element(fields, b'abc'), security_element(99, security, b'abc')]

    def test_element_37_wrapping_matches_static_evidence(self):
        wlan, security = self.elements()
        self.assertEqual(wlan.hex(),
                         '00250024' '12345678' '0000' '0400' '001a'
                         '0102000000000003616263' '000000000000' '0000000000' '54657374')
        self.assertEqual(security.hex(),
                         '0025001e' '12345678' '0000' '0063' '0014'
                         '01020064' '0000' '01' '00' '01' '02' '02' '00000e10' '0003' '616263')
        self.assertEqual(decode_element(wlan).private_type, 1024)
        self.assertEqual(decode_element(security).private_type, 99)

    def test_suppress_ssid_is_the_only_flag_the_ap_keeps(self):
        # The parser retains the last of the five flag bytes and drops the other
        # four, so a broadcast WLAN has to end the flags with 00.
        hidden = add_wlan_fields(1, 2, b'Test', suppress_ssid=1)
        broadcast = add_wlan_fields(1, 2, b'Test')
        self.assertTrue(hidden['ssid_hex'], broadcast['ssid_hex'])
        hidden_bytes = decode_element(add_wlan_element(hidden)).private_type
        self.assertEqual(hidden_bytes, 1024)
        self.assertIn('0000000001', encode_add_wlan(hidden).hex())
        self.assertIn('0000000000', encode_add_wlan(broadcast).hex())
        self.assertNotEqual(encode_add_wlan(hidden), encode_add_wlan(broadcast))

    def test_configuration_update_frame_matches_explicit_vector(self):
        raw = Controller(ac_name='openac').configuration_update(self.elements())
        self.assertEqual(raw.hex(),
                         '0010000000000000' '00000007' '01' '004d' '00'
                         + self.elements()[0].hex() + self.elements()[1].hex())
        message = capwap.decode_control(raw)
        self.assertEqual(message['message'], 'Configuration Update Request')
        self.assertEqual([len(body) for _, body in message['elements']], [36, 30])
        self.assertEqual(sum(4 + len(body) for _, body in message['elements']), 74)

    def test_wlan_update_waits_for_run_and_fires_once(self):
        controller = Controller(wlan_encoding='rfc', wlan_config=[dict(
            wlan_id=1, ssid=b'lab', key=b'',
            security=dict(private_type=99,
                          fields=psk_security_fields(99, 1, 1, auth_type=2,
                                                     encryption_algorithm=2),
                          secret=b'12345678'))])
        self.assertIsNone(controller.wlan_update(PEER))
        controller.peer(PEER)['state'] = 'configured'
        self.assertIsNone(controller.wlan_update(PEER))
        controller.peer(PEER)['state'] = 'run'
        update = controller.wlan_update(PEER)
        message = capwap.decode_control(update)
        self.assertEqual(message['msg_type'], capwap.MSG_CONFIG_UPDATE_REQUEST)
        private = [decode_element(capwap.encode_element(etype, value)).private_type
                   for etype, value in message['elements']]
        self.assertEqual(private, [1024, 99])
        self.assertIsNone(controller.wlan_update(PEER))

    def test_radio_update_sends_one_message_per_radio_after_run(self):
        controller = Controller(radio_config=[dict(radio_id=1, channel=6,
                                                   tx_power_dbm=19, band=1),
                                             dict(radio_id=2, channel=52,
                                                  tx_power_dbm=27, band=2)])
        self.assertIsNone(controller.radio_update(PEER))
        controller.peer(PEER)['state'] = 'run'
        first = capwap.decode_control(controller.radio_update(PEER))
        self.assertEqual(first['msg_type'], capwap.MSG_CONFIG_UPDATE_REQUEST)
        # The vendor AC sends one Configuration Update per radio, not a batch:
        # five standard elements, then the vendor block wrapped in element 37.
        self.assertEqual([kind for kind, _body in first['elements']],
                         [31, 1028, 1030, 1041, 1046, 37, 37, 37, 37])
        self.assertEqual(first['elements'][3][1].hex(), '01000013')
        second = capwap.decode_control(controller.radio_update(PEER))
        self.assertEqual([kind for kind, _body in second['elements']],
                         [31, 1028, 1030, 1041, 1046, 37, 37, 37, 37, 37])
        self.assertEqual(second['elements'][1][1].hex(), '0200340200000000')
        self.assertEqual(second['elements'][3][1].hex(), '0200001b')
        self.assertIsNone(controller.radio_update(PEER))

    def test_an_association_report_is_acknowledged(self):
        controller = Controller()
        controller.peer(PEER)['state'] = 'run'
        payload = bytes.fromhex('0201e2f1e10b5242ffffffd6000000022000')
        element = encode_vendor(VendorElement(vendor_field=OBSERVED_VENDOR_FIELD,
                                             vendor_type=2, private_type=2,
                                             payload=payload))
        reply = controller.handle(capwap.encode_control(
            capwap.MSG_WTP_EVENT_REQUEST, 9, element, vendor_length=True), PEER, trusted=True)
        message = capwap.decode_control(reply)
        self.assertEqual(message['msg_type'], capwap.MSG_WTP_EVENT_RESPONSE)
        self.assertEqual([kind for kind, _body in message['elements']], [33, 37])
        body = message['elements'][1][1]
        private = decode_element(capwap.encode_element(37, bytes(body)))
        self.assertEqual(private.private_type, 4)
        self.assertEqual(private.vendor_type, 4)
        self.assertEqual(private.payload.hex(), '0201e2f1e10b524200000000000000022000')

    def test_client_events_in_a_wtp_event_request_reach_the_table(self):
        controller = Controller()
        controller.peer(PEER)['state'] = 'run'
        payload = bytes.fromhex('70c93291ccd1ffffffbc000000020000')
        element = encode_vendor(VendorElement(vendor_field=OBSERVED_VENDOR_FIELD,
                                              vendor_type=2, private_type=2,
                                              payload=payload))
        request = capwap.encode_control(capwap.MSG_WTP_EVENT_REQUEST, 9, element,
                                       vendor_length=True)
        reply = controller.handle(request, PEER, trusted=True)
        self.assertEqual(capwap.decode_control(reply)['msg_type'],
                         capwap.MSG_WTP_EVENT_RESPONSE)
        self.assertEqual(controller.clients.summary(),
                         dict(count=1, weakest_rssi=-68, macs=['70:c9:32:91:cc:d1']))

    def test_wlan_push_waits_for_the_radio_block(self):
        controller = Controller(wlan_encoding='rfc',
                                radio_config=[dict(radio_id=1, channel=6,
                                                   tx_power_dbm=19, band=1),
                                             dict(radio_id=2, channel=52,
                                                  tx_power_dbm=27, band=2)],
                                wlan_config=[dict(
                                    wlan_id=1, ssid=b'lab', key=b'',
                                    security=dict(private_type=99,
                                                  fields=psk_security_fields(
                                                      99, 1, 1, auth_type=2,
                                                      encryption_algorithm=2),
                                                  secret=b'12345678'))])
        controller.peer(PEER)['state'] = 'run'
        self.assertIsNotNone(controller.radio_update(PEER))
        self.assertIsNone(controller.wlan_update(PEER))
        self.assertIsNotNone(controller.radio_update(PEER))
        self.assertIsNone(controller.radio_update(PEER))
        self.assertIsNotNone(controller.wlan_update(PEER))

    def test_several_wlans_go_out_one_message_each(self):
        controller = Controller(wlan_config=[
            dict(radio_id=1, wlan_id=1, ssid=b'one', psk=b'aaaaaaaa', encryption=1,
                 vlan=1, security=dict(private_type=99, secret=b'aaaaaaaa',
                                       fields=psk_security_fields(99, 1, 1, auth_type=3,
                                                                  encryption_algorithm=2))),
            dict(radio_id=1, wlan_id=2, ssid=b'two', psk=b'bbbbbbbb', encryption=1,
                 vlan=2, security=dict(private_type=99, secret=b'bbbbbbbb',
                                       fields=psk_security_fields(99, 1, 2, auth_type=3,
                                                                  encryption_algorithm=2)))])
        controller.peer(PEER)['state'] = 'run'
        first = controller.wlan_update(PEER)
        second = controller.wlan_update(PEER)
        self.assertIsNone(controller.wlan_update(PEER))
        self.assertIn(b'one', first)
        self.assertNotIn(b'two', first)
        self.assertIn(b'two', second)

    def test_system_push_goes_out_in_the_three_bursts_the_vendor_uses(self):
        from openac_research import system_push
        before_radio, before_wlan, after_wlan = system_push.phases()
        controller = Controller(system_config={},
                                radio_config=[dict(radio_id=1, channel=6,
                                                   tx_power_dbm=19, band=1)],
                                wlan_config=[dict(
                                    radio_id=1, wlan_id=1, ssid=b'lab', psk=b'aaaaaaaa',
                                    encryption=1, vlan=1,
                                    security=dict(private_type=99, secret=b'aaaaaaaa',
                                                  fields=psk_security_fields(
                                                      99, 1, 1, auth_type=3,
                                                      encryption_algorithm=2)))])
        controller.peer(PEER)['state'] = 'run'
        # burst 1 drains before the radios
        sent = 0
        while controller.system_update(PEER, 0) is not None:
            sent += 1
        self.assertEqual(sent, len(before_radio))
        # burst 2 waits for the radios, burst 3 for the services
        self.assertIsNone(controller.system_update(PEER, 1))
        self.assertIsNone(controller.system_update(PEER, 2))
        self.assertIsNotNone(controller.radio_update(PEER))
        sent = 0
        while controller.system_update(PEER, 1) is not None:
            sent += 1
        self.assertEqual(sent, len(before_wlan))
        self.assertIsNone(controller.system_update(PEER, 2))
        self.assertIsNotNone(controller.wlan_update(PEER))
        sent = 0
        while controller.system_update(PEER, 2) is not None:
            sent += 1
        self.assertEqual(sent, len(after_wlan))

    def test_roam_update_follows_the_radio_block(self):
        controller = Controller(radio_config=[dict(radio_id=1, channel=6,
                                                   tx_power_dbm=19, band=1),
                                             dict(radio_id=2, channel=52,
                                                  tx_power_dbm=27, band=2)],
                                roam_control={})
        self.assertIsNone(controller.roam_update(PEER))
        controller.peer(PEER)['state'] = 'run'
        self.assertIsNotNone(controller.radio_update(PEER))
        self.assertIsNone(controller.roam_update(PEER))
        self.assertIsNotNone(controller.radio_update(PEER))
        update = controller.roam_update(PEER)
        message = capwap.decode_control(update)
        self.assertEqual([kind for kind, _body in message['elements']], [37])
        private = decode_element(capwap.encode_element(*message['elements'][0])).private_type
        self.assertEqual(private, 87)
        self.assertIsNone(controller.roam_update(PEER))

    def test_join_template_keeps_the_recorded_bytes_and_patches_the_sequence(self):
        template = capwap.encode_control(
            capwap.MSG_JOIN_RESPONSE, 1,
            b'\x00\x21\x00\x04\x00\x00\x00\x00' + b'\x00\x01\x00\x04\x00\x00\x00\x00',
            vendor_length=True)
        controller = Controller(join_template=template)
        controller.peer(PEER)['state'] = 'discovered'
        reply = controller.handle(capwap.encode_control(capwap.MSG_JOIN_REQUEST, 7),
                                  PEER, trusted=True)
        self.assertEqual(len(reply), len(template))
        self.assertEqual(capwap.decode_control(reply)['sequence'], 7)
        self.assertEqual(reply[:12], template[:12])
        self.assertEqual(reply[13:], template[13:])

    def test_vendor_wlan_bytes_match_a_real_adoption(self):
        # Both elements the vendor AC sent to a factory-default AP, captured
        # from the wire, must come back byte for byte.
        captured = {
            (1, 1, 'IOTWifi', 1):
                '0400001a01018000000000000000000000000000000101494f5457696669'
                '002500241234567800630063001a010100000064030001030200015180'
                '0009393632393738393236',
            (2, 1, 'RoomWifi', 4):
                '0400001b02018000000000000000000000000000000101526f6f6d57696669'
                '002500241234567800630063001a020400000064030004030200015180'
                '0009393632393738393236',
        }
        for (radio, wlan_id, ssid, index), expected in captured.items():
            built = b''.join(vendor_wlan_elements(radio, wlan_id, ssid, '962978926',
                                                  encryption=index))
            self.assertEqual(built.hex(), expected)

    def test_status_and_join_templates_keep_recorded_bytes(self):
        status = capwap.encode_control(capwap.MSG_CONFIG_STATUS_RESPONSE, 1,
                                       b'\x00\x17\x00\x04\x00\x00\x0e\x10',
                                       vendor_length=True)
        controller = Controller(status_template=status)
        reply = controller._config_status_response(9)
        self.assertEqual(len(reply), len(status))
        self.assertEqual(capwap.decode_control(reply)['sequence'], 9)
        self.assertEqual(reply[:12], status[:12])

    def test_vendor_wlan_encryption_must_be_a_known_mode(self):
        # 2, 3 and 5 were probed on hardware and the AP answered nothing at all,
        # so the builder refuses them instead of emitting a body the AP drops.
        for bad in (2, 3, 5, 255):
            with self.assertRaises(ValueError):
                vendor_wlan_elements(1, 1, 'x', '962978926', encryption=bad)
        open_network = vendor_wlan_elements(1, 1, 'OpenProbe', encryption=0)
        self.assertEqual(len(open_network), 1)
        self.assertEqual(open_network[0][:4].hex(), '0400001c')  # 19 + len('OpenProbe')
        self.assertIn(b'OpenProbe', open_network[0])

    def test_config_template_replays_one_message_per_peer_datagram(self):
        # A recorded vendor push paces itself: the AP's response to one update
        # is what triggers the next, so only one message is handed out per call.
        recorded = [capwap.encode_control(capwap.MSG_CONFIG_UPDATE_REQUEST, 1, b'\x00\x25\x00\x06'
                                          b'\x00\x00\x00\x00\x00\x00\x00\x01', vendor_length=True),
                    capwap.encode_control(capwap.MSG_CONFIG_UPDATE_REQUEST, 2, b'\x00\x25\x00\x06'
                                          b'\x00\x00\x00\x00\x00\x00\x00\x02', vendor_length=True)]
        controller = Controller(config_template=recorded)
        self.assertIsNone(controller.wlan_update(PEER))
        controller.peer(PEER)['state'] = 'run'
        self.assertEqual(controller.wlan_update(PEER), recorded[0])
        self.assertEqual(controller.wlan_update(PEER), recorded[1])
        self.assertIsNone(controller.wlan_update(PEER))
        other = ('198.51.100.7', 1)
        controller.peer(other)['state'] = 'run'
        self.assertEqual(controller.wlan_update(other), recorded[0])

    def test_vendor_wlan_encoding_pushes_a_top_level_element_1024(self):
        controller = Controller(wlan_config=[dict(
            radio_id=1, wlan_id=1, ssid=b'IOTWifi', psk=b'962978926',
            encryption=1)])
        controller.peer(PEER)['state'] = 'run'
        message = capwap.decode_control(controller.wlan_update(PEER))
        # The vendor's own message type, not a Configuration Update Request.
        self.assertEqual(message['msg_type'], 0x0033DD01)
        self.assertEqual(message['element_names'],
                         ['ieee 802.11 add wlan (element 1024)',
                          'vendor specific payload (element 37)'])
        self.assertEqual(b''.join(bytes(value) for _kind, value in message['elements']).hex(),
                         '01018000000000000000000000000000000101494f5457696669'
                         '1234567800630063001a010100000064030001030200015180'
                         '0009393632393738393236')

    def test_wlan_builder_bounds_and_unestablished_shapes(self):
        controller = Controller()
        with self.assertRaises(ValueError):
            controller.wlan_elements([dict(wlan_id=1, ssid='x' * 33)])
        with self.assertRaises(ValueError):
            controller.wlan_elements([dict(wlan_id=1, ssid=b'x', radio_id=256)])
        unestablished = psk_security_fields(99, 1, 1, auth_type=1,
                                           encryption_algorithm=1, mode=3)
        with self.assertRaises(ValueError):
            controller.wlan_elements([dict(wlan_id=1, ssid=b'x',
                                           security=dict(private_type=99,
                                                         fields=unestablished))])

    def test_batching_requires_an_explicit_opt_in(self):
        controller = Controller()
        wlans = [dict(wlan_id=1, ssid=b'a'), dict(wlan_id=2, ssid=b'b')]
        with self.assertRaises(ValueError):
            controller.wlan_elements(wlans)
        self.assertEqual(len(controller.wlan_elements(wlans, allow_batch=True)), 2)


class ServiceTests(unittest.TestCase):
    def test_dtls_datagram_opens_a_session_without_answering_garbage(self):
        sent = []
        event = handle_datagram(Controller(), sent.append,
                                capwap.wrap_dtls(bytes.fromhex('16feff00')), PEER)
        self.assertEqual(event['event'], 'dtls')
        self.assertEqual(event['dtls_state'], 'await_client_hello')
        self.assertEqual(sent, [])
        self.assertNotIn('payload', event)

    def test_dtls_message_is_trusted_so_join_is_answered(self):
        # Inside DTLS the plaintext restriction of RFC 5415 4.1 does not apply.
        controller = Controller(ac_name='openac')
        controller.handle(capwap.encode_control(capwap.MSG_DISCOVERY_REQUEST, 1), PEER)
        reply = controller.handle(capwap.encode_control(capwap.MSG_JOIN_REQUEST, 2),
                                  PEER, trusted=True)
        message = capwap.decode_control(reply)
        self.assertEqual(message['msg_type'], capwap.MSG_JOIN_RESPONSE)
        self.assertEqual(controller.peer(PEER)['state'], 'joined')

    def test_handle_datagram_reports_malformed_without_leaking_input(self):
        sent = []
        event = handle_datagram(Controller(), sent.append, b'NotCAPWAPsecret', PEER)
        self.assertEqual(event['event'], 'ignored')
        self.assertNotIn('NotCAPWAPsecret', repr(event))
        self.assertEqual(sent, [])

    def test_ap_keeps_its_datagram_header_inside_the_dtls_channel(self):
        # The AP encrypts the CAPWAP header it built, so the plaintext carries
        # payload type DTLS over a control message. as_control must undo that
        # without touching a header that is already clear.
        join = capwap.encode_control(capwap.MSG_JOIN_REQUEST, 7, b'')
        self.assertEqual(join[0], 0x00)
        as_sent_by_ap = b'\x01' + join[1:]
        with self.assertRaises(ValueError):
            capwap.decode_control(as_sent_by_ap)
        message = capwap.decode_control(capwap.as_control(as_sent_by_ap))
        self.assertEqual(message['msg_type'], capwap.MSG_JOIN_REQUEST)
        self.assertEqual(capwap.as_control(join), join)
        self.assertEqual(capwap.as_control(b''), b'')

    def test_loopback_discovery_gets_a_response_from_the_socket(self):
        server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        client = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            server.bind(('127.0.0.1', 0))
            server.settimeout(2.0)
            client.settimeout(2.0)
            client.sendto(discovery_request(sequence=4), server.getsockname())
            events = serve(Controller(ac_name='openac'), sock=server, max_datagrams=1)
            self.assertEqual([event['event'] for event in events], ['replied'])
            self.assertEqual(events[0]['message'], 'Discovery Request')
            reply, _ = client.recvfrom(4096)
            message = capwap.decode_control(reply)
            self.assertEqual(message['message'], 'Discovery Response')
            self.assertEqual(message['sequence'], 4)
            self.assertEqual(message['elements'],
                             [(capwap.EL_AC_DESCRIPTOR, bytes.fromhex('00000000' '00000000'
                                                                      '00000040')),
                              (capwap.EL_AC_NAME, b'openac')])
        finally:
            server.close()
            client.close()

    def test_unknown_peer_second_datagram_reuses_session(self):
        controller = Controller()
        sent = []
        for _ in range(2):
            handle_datagram(controller, sent.append, discovery_request(), PEER)
        self.assertEqual(len(sent), 2)
        self.assertEqual(controller.peer(PEER)['requests'], 2)


class CommandLineTests(unittest.TestCase):
    def run_cli(self, *args):
        return subprocess.run([sys.executable, '-m', 'openac_research.ac', *args],
                              cwd=ROOT, capture_output=True, text=True)

    def test_help_lists_the_runtime_and_its_limit(self):
        result = self.run_cli('--help')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('Discovery', result.stdout)

    def test_invalid_address_and_port_are_rejected_without_traceback(self):
        for args in [('--control-ipv4', '1.2.3.999'), ('--control-ipv4', '1.2.3'),
                     ('--port', 'not-a-number')]:
            result = self.run_cli(*args)
            self.assertEqual(result.returncode, 2)
            self.assertNotIn('Traceback', result.stderr)
