"""Extract symbol-backed CAPWAP descriptors from the analyzed AP ELF.

No input bytes are executed. This is intentionally specific to this firmware.
"""
import argparse
import csv
import hashlib
import json
import pathlib
import struct

EXPECTED = 'a4bbe07741ea0eaceb890466aba21bd0d74670e72388addd188c50c92ec08b71'


def analyze(data):
    if data[:6] != b'\x7fELF\x01\x01':
        raise ValueError('ELF32 little-endian input required')
    if struct.unpack_from('<H', data, 18)[0] != 40:
        raise ValueError('ARM ELF required')
    offset = struct.unpack_from('<I', data, 32)[0]
    stride, count = struct.unpack_from('<HH', data, 46)
    sections = [struct.unpack_from('<10I', data, offset + i * stride)
                for i in range(count)]

    def cstring(raw, at):
        return raw[at:raw.index(0, at)].decode('utf-8', errors='replace')

    def file_offset(address, length=1):
        for sec in sections:
            if sec[1] != 8 and sec[3] <= address and address + length <= sec[3] + sec[5]:
                return sec[4] + address - sec[3]
        raise ValueError('Address is not in a file-backed section')

    symbols = []
    for sec in sections:
        if sec[1] not in (2, 11):
            continue
        strings_sec = sections[sec[6]]
        strings = data[strings_sec[4]:strings_sec[4] + strings_sec[5]]
        for at in range(sec[4], sec[4] + sec[5], sec[9]):
            name, address, size, info, other, index = struct.unpack_from('<IIIBBH', data, at)
            symbols.append(dict(name=cstring(strings, name), address=address,
                                size=size, type=info & 15, section=index))
    functions = {s['address']: s['name'] for s in symbols
                 if s['type'] == 2 and s['section']}
    named = {s['name']: s for s in symbols if s['section']}
    # Statically propagate addresses through the small initializer. Only
    # unconditional literal/register loads, ADD and STR are accepted. This
    # does not launch dms, call its functions, or perform host memory writes.
    initializer = named['vendorPayloadsInit']
    table_address = named['gVendorPayloadsArray']['address']
    registers = [0] * 16
    assignments = {}
    table_entries = {}
    for pc in range(initializer['address'], initializer['address'] + initializer['size'], 4):
        registers[15] = pc + 8
        instruction = struct.unpack_from('<I', data, file_offset(pc, 4))[0]
        if instruction == 0xe12fff1e:  # bx lr
            break
        if instruction >> 28 != 14:
            raise ValueError('Unexpected conditional initializer instruction')
        rn, rd = (instruction >> 16) & 15, (instruction >> 12) & 15
        if (instruction >> 26) & 3 == 1:
            delta = instruction & 4095
            if instruction & (1 << 25):
                if (instruction >> 5) & 3:
                    raise ValueError('Unexpected shifted initializer load')
                delta = registers[instruction & 15] << ((instruction >> 7) & 31)
            address = registers[rn] + (delta if instruction & (1 << 23) else -delta)
            if instruction & (1 << 20):
                registers[rd] = assignments[address] if address in assignments else struct.unpack_from(
                    '<I', data, file_offset(address, 4))[0]
            else:
                assignments[address] = registers[rd]
                if table_address <= address < table_address + 193 * 4:
                    table_entries[(address - table_address) // 4] = registers[rd]
        elif instruction & 0x0fe00000 == 0x00800000:
            registers[rd] = (registers[rn] + registers[instruction & 15]) & 0xffffffff
        else:
            raise ValueError('Unsupported initializer instruction; refusing to guess')
    else:
        raise ValueError('Initializer has no supported return')
    descriptors = []
    for symbol in symbols:
        if not (symbol['name'].startswith('CWVendor') and symbol['size'] == 92
                and symbol['type'] == 1 and symbol['section']):
            continue
        at = file_offset(symbol['address'], 92)
        raw = data[at:at + 92]
        type_id, *callbacks = struct.unpack_from('<7I', raw, 64)
        if type_id > 192:
            raise ValueError('Unexpected descriptor ID; not the analyzed layout')
        descriptors.append(dict(
            symbol=symbol['name'], virtual_address=hex(symbol['address']),
            file_offset=hex(at), label=raw[:64].split(b'\0')[0].decode(),
            private_type_id=type_id,
            registered_by_vendorPayloadsInit=table_entries.get(type_id) == symbol['address'],
            callbacks={name: dict(address=hex(value), symbol=functions.get(value))
                       for name, value in zip(
                           ['size_0x44', 'assemble_0x48', 'parse_0x4c',
                            'create_0x50', 'callback_0x54', 'callback_0x58'], callbacks)}))
    descriptors.sort(key=lambda d: d['private_type_id'])
    return dict(sha256=hashlib.sha256(data).hexdigest(), symbol_entries=len(symbols),
                defined_function_entries=sum(s['type'] == 2 and bool(s['section']) for s in symbols),
                descriptor_count=len(descriptors), initializer_registration_count=len(table_entries),
                descriptors=descriptors,
                limits=['Static descriptor objects, not a complete compatibility guarantee.',
                        'Addresses are ELF virtual addresses; file_offset is separate.',
                        'Callback roles at 0x54/0x58 have not been fully established.'])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('dms', type=pathlib.Path)
    parser.add_argument('--output', type=pathlib.Path, required=True)
    args = parser.parse_args()
    data = args.dms.read_bytes()
    if hashlib.sha256(data).hexdigest() != EXPECTED:
        parser.error('Input does not match the analyzed AP dms SHA-256')
    result = analyze(data)
    args.output.mkdir(parents=True, exist_ok=False)
    (args.output / 'ap_protocol_map.json').write_text(
        json.dumps(result, ensure_ascii=False, indent=2), encoding='utf-8')
    fields = ['private_type_id', 'symbol', 'label', 'virtual_address', 'file_offset',
              'registered_by_vendorPayloadsInit']
    with (args.output / 'ap_protocol_map.csv').open('w', encoding='utf-8-sig', newline='') as f:
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader()
        writer.writerows({k: row[k] for k in fields} for row in result['descriptors'])
    print('Extracted', result['descriptor_count'], 'private descriptor objects')


if __name__ == '__main__':
    main()
