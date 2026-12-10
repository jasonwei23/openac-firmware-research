"""Per-radio configuration, pinned to the two messages the vendor AC sent."""
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from openac_research import capwap, radio
from openac_research.vendor_codec import decode_element

# Captured from the vendor AC while it configured the radios of a
# TL-7AP5100HC. Radio 1: channel 6, 19 dBm, both RSSI thresholds -80, mode 12.
# Radio 2: channel 52, 27 dBm, both thresholds -85, mode 13.
RECORDED = {
    1: ('0010430000000000000000070c00da00001f00020101040400080100060200000000'
        '040600100100092a0000092a0000000000000000041100040100001304160010010108'
        '010000000000000064434e2000002500240000000000000008001a010c020101000001'
        '0100000000000a0001b001b00f000000000000250041000000000000000a0037010c18'
        '300000000000122448606c00000000020400000b1600000002040b1600000000000000'
        '000c1218243048606c0000000000ff1f000025000e00000000000000a0000401001700'
        '00250012000000000000008e0008010001000000000b'),
    2: ('0010430000000000000000070d00ec00001f000202010404000802003402000000000406'
        '00100200092a0000092a0000000000000000041100040200001b04160010020108010000'
        '000000000064434e2000002500240000000000000008001a020d02010100000101000000'
        '00000a0001ab01ab0f000000000000250041000000000000000a0037020c183000000000'
        '00122448606c00000000020400000b1600000002040b1600000000000000000c12182430'
        '48606c0000000000ff1f000025000e000000000000002b000402000b000025000e000000'
        '00000000a000040200170000250012000000000000008e0008020001000000000c'),
}


def recorded_elements(raw_hex):
    """The recorded message as raw elements, ready to compare."""
    message = capwap.decode_control(capwap.as_control(bytes.fromhex(raw_hex)))
    return [capwap.encode_element(kind, value) for kind, value in message['elements']]


def vendor_payloads(elements):
    """The vendor elements of a block, keyed by private type."""
    return {decode_element(element).private_type: decode_element(element).payload
            for element in elements if bytes(element)[:2] == b'\x00\x25'}


class FramingTests(unittest.TestCase):
    def test_radio_one_matches_the_capture_byte_for_byte(self):
        ours = radio.radio_config(1, 6, 19, band=1, rssi_restrict=-80, rssi_kick=-80)
        self.assertEqual([bytes(element) for element in ours],
                         recorded_elements(RECORDED[1]))

    def test_radio_two_matches_the_capture_byte_for_byte(self):
        ours = radio.radio_config(2, 52, 27, band=2, rssi_restrict=-85, rssi_kick=-85)
        self.assertEqual([bytes(element) for element in ours],
                         recorded_elements(RECORDED[2]))

    def test_vendor_elements_use_the_zero_vendor_field(self):
        # The WLAN elements carry 0x12345678; the radio ones do not, and an AP
        # ignores the whole block if this differs even though it answers result=0.
        for element in radio.radio_config(1, 6, 19, band=1):
            if bytes(element)[:2] != b'\x00\x25':
                continue
            decoded = decode_element(element)
            self.assertEqual((decoded.vendor_field, decoded.vendor_type), (0, 0))

    def test_vendor_payloads_repeat_the_radio_id(self):
        payloads = vendor_payloads(radio.radio_config(2, 52, 27, band=2))
        self.assertEqual(sorted(payloads), [8, 10, 43, 142, 160])
        for private_type, payload in payloads.items():
            self.assertEqual(payload[0], 2, private_type)

    def test_private_eight_carries_the_mode_and_both_thresholds(self):
        payload = vendor_payloads(radio.radio_config(1, 6, 19, band=1,
                                                     rssi_restrict=-70,
                                                     rssi_kick=-75))[8]
        # Two bytes of (radio, mode) then the 24-byte body, whose bytes 15 and
        # 17 are the two thresholds.
        self.assertEqual(payload[:2], bytes([1, 12]))
        self.assertEqual((payload[17], payload[19]), (0xba, 0xb5))
        self.assertEqual(len(payload), 26)

    def test_five_ghz_only_element_is_absent_on_24(self):
        self.assertEqual(sorted(vendor_payloads(radio.radio_config(1, 6, 19, band=1))),
                         [8, 10, 142, 160])


class ParameterTests(unittest.TestCase):
    def test_channel_and_power_reach_the_bytes(self):
        elements = radio.radio_config(1, 11, 14, band=1)
        body = capwap.decode_control(capwap.encode_control(
            capwap.MSG_CONFIG_UPDATE_REQUEST, 1, b''.join(bytes(e) for e in elements),
            vendor_length=True))['elements']
        self.assertEqual(body[1][1].hex(), '01000b0200000000')
        self.assertEqual(body[3][1].hex(), '0100000e')

    def test_mode_override_reaches_private_eight(self):
        payload = vendor_payloads(radio.radio_config(1, 6, 19, band=1, mode=99))[8]
        self.assertEqual(payload[1], 99)

    def test_bad_arguments_are_rejected(self):
        with self.assertRaises(ValueError):
            radio.radio_config(1, 6, 19, band=3)
        with self.assertRaises(ValueError):
            radio.radio_config(1, 6, 19, mode=300)
        with self.assertRaises(ValueError):
            radio.dss_control(1, -1)
        with self.assertRaises(ValueError):
            radio.tx_power(1, 300)
        with self.assertRaises(ValueError):
            radio.wtp_radio_configuration(1, country='CN')
        with self.assertRaises(ValueError):
            radio.custom_radio_param(1, 12, rssi_kick=-200)
        with self.assertRaises(ValueError):
            radio.radio_admin_state(256)

    def test_radio_can_be_disabled(self):
        self.assertEqual(radio.radio_admin_state(2, enabled=False).hex(),
                         '001f00020200')


class TemplateTests(unittest.TestCase):
    def test_recorded_radio_block_is_replaced_in_place(self):
        recorded = recorded_elements(RECORDED[1])
        frame = capwap.encode_control(capwap.MSG_CONFIG_UPDATE_REQUEST, 12,
                                      b''.join(recorded), vendor_length=True)
        other = capwap.encode_control(capwap.MSG_CONFIG_UPDATE_REQUEST, 13,
                                      recorded[5], vendor_length=True)
        patched = radio.override_config_template(
            [frame, other], {1: dict(radio_id=1, channel=11, tx_power_dbm=14, band=1)})
        self.assertEqual(patched[1], other)
        message = capwap.decode_control(patched[0])
        self.assertEqual(message['sequence'], 12)
        self.assertEqual(message['elements'][1][1].hex(), '01000b0200000000')
        self.assertEqual(message['elements'][3][1].hex(), '0100000e')
        self.assertEqual(len(patched[0]), len(frame))

    def test_frames_without_an_override_pass_through(self):
        frame = capwap.encode_control(capwap.MSG_CONFIG_UPDATE_REQUEST, 4,
                                      b''.join(recorded_elements(RECORDED[1])),
                                      vendor_length=True)
        self.assertEqual(radio.override_config_template([frame], {}), [frame])


class CliSpecTests(unittest.TestCase):
    def test_spec_becomes_radio_keywords(self):
        from openac_research.ac import parse_radio_spec
        self.assertEqual(parse_radio_spec('2:52:27'),
                         dict(radio_id=2, channel=52, tx_power_dbm=27, band=2))
        self.assertEqual(parse_radio_spec('1:6:19:-78:-82'),
                         dict(radio_id=1, channel=6, tx_power_dbm=19, band=1,
                              rssi_restrict=-78, rssi_kick=-82))

    def test_wlan_spec_becomes_a_service(self):
        from openac_research.ac import parse_wlan_spec
        self.assertEqual(parse_wlan_spec('Lab:secret'),
                         dict(ssid='Lab', psk='secret', encryption=1, vlan=1))
        self.assertEqual(parse_wlan_spec('Guest::0:20'),
                         dict(ssid='Guest', psk='', encryption=0, vlan=20))
        self.assertEqual(parse_wlan_spec('Lab:pass:4:30'),
                         dict(ssid='Lab', psk='pass', encryption=4, vlan=30))

    def test_bad_wlan_specs_are_rejected(self):
        from openac_research.ac import parse_wlan_spec
        for spec in ('noColon', 'x:y:zz', 'x:y:7'):
            with self.assertRaises(ValueError):
                parse_wlan_spec(spec)

    def test_bad_specs_are_rejected(self):
        from openac_research.ac import parse_radio_spec
        for spec in ('1:6', '3:6:19', 'x:6:19', '1:6:19:-80:-80:-80', '1:6:x'):
            with self.assertRaises(ValueError):
                parse_radio_spec(spec)


if __name__ == '__main__':
    unittest.main()
