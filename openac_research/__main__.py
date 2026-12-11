"""Command-line access to evidence-backed offline element decoders."""
import argparse
import json
import pathlib

from . import elements, private_elements
from .vendor_codec import decode_element, decode_protocol_version, OBSERVED_VENDOR_FIELD
from .portal import decode_portal_sync
from .wlan import decode_add_wlan, decode_security, decode_wlan_list, decode_radio


def decode(data, element_type, private_type=None, capability_word0=0, capability_word2=0):
    """Decode one element or an explicitly identified payload.

    Unknown payloads are counted, not printed: opaque bytes may contain secrets.
    The known vendor field and vendor type gate interpretation of private IDs.
    """
    if element_type == 1024:
        return decode_add_wlan(data)
    if element_type != 37:
        raise ValueError('Only element types 37 and 1024 are supported')
    if private_type is None:
        element = decode_element(data)
        result = dict(vendor_field=element.vendor_field, vendor_type=element.vendor_type,
                      private_type=element.private_type,
                      private_name=elements.describe(element.private_type, private=True))
        if element.vendor_field != OBSERVED_VENDOR_FIELD or element.vendor_type != 0:
            result['opaque_payload_length'] = len(element.payload)
            return result
        result['decoded'] = decode(element.payload, 37, element.private_type,
                                   capability_word0, capability_word2)
        return result
    if private_type == 0:
        # This helper validates the private type and exact payload length.
        from .vendor_codec import VendorElement
        return dict(version_values=decode_protocol_version(VendorElement(0, 0, 0, data)))
    if private_type in (9, 99):
        return decode_security(private_type, data)
    if private_type == 30:
        return decode_wlan_list(data)
    if private_type == 42:
        return decode_portal_sync(data)
    if private_type == 8:
        return decode_radio(data, capability_word0, capability_word2)
    if private_type in private_elements.CODECS:
        return private_elements.decode(private_type, data)
    return dict(private_type=private_type, opaque_payload_length=len(data))


def uint(text):
    try:
        value = int(text, 0)
    except ValueError:
        raise argparse.ArgumentTypeError('Expected an unsigned integer') from None
    if not 0 <= value <= 0xffffffff:
        raise argparse.ArgumentTypeError('Integer outside uint32 range')
    return value


def element_registry():
    """The observed element table, split into its two namespaces."""
    def rows(table):
        return [dict(type=spec.element_type, name=spec.name,
                     min_length=spec.minimum, max_length=spec.maximum)
                for spec in sorted(table.values(), key=lambda s: s.element_type)]
    return dict(standard=rows(elements.STANDARD), private=rows(elements.PRIVATE))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--element', type=uint, choices=(37, 1024),
                        help='Element type; omit together with --list-elements')
    parser.add_argument('--private-type', type=uint, help='Input is a private payload, without framing')
    inputs = parser.add_mutually_exclusive_group(required=True)
    inputs.add_argument('--hex', dest='hex_data', help='Hexadecimal synthetic element/payload')
    inputs.add_argument('--input', type=pathlib.Path, help='File containing one binary element/payload')
    inputs.add_argument('--list-elements', action='store_true',
                        help='Print the element registry instead of decoding input')
    parser.add_argument('--capability-word0', type=uint, default=0)
    parser.add_argument('--capability-word2', type=uint, default=0)
    args = parser.parse_args()
    if args.list_elements:
        if args.element is not None or args.private_type is not None:
            parser.error('--list-elements takes no element input')
        print(json.dumps(element_registry(), ensure_ascii=False, indent=2))
        return
    if args.element is None:
        parser.error('--element is required unless --list-elements is used')
    if args.private_type is not None and (args.element != 37 or args.private_type > 65535):
        parser.error('--private-type requires element 37 and a uint16 value')
    try:
        data = bytes.fromhex(args.hex_data) if args.hex_data is not None else args.input.read_bytes()
        result = decode(data, args.element, args.private_type,
                        args.capability_word0, args.capability_word2)
    except (ValueError, OSError):
        # Do not echo input, paths, keys, or opaque bytes in error output.
        parser.error('Unable to decode input; check format, lengths, and capability flags')
    print(json.dumps(result, ensure_ascii=False, indent=2))


if __name__ == '__main__':
    main()
