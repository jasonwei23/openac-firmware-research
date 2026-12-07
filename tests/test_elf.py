import importlib.util
import pathlib
import struct
import tempfile
import unittest

from fixtures import elf32
from openac_research.elf import ELF32

ROOT = pathlib.Path(__file__).resolve().parents[1]


def load_tool(name, relative):
    spec = importlib.util.spec_from_file_location(name, ROOT / relative)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class ELFTests(unittest.TestCase):
    def test_sectionless_arm_and_mips_metadata(self):
        for endian, machine in [('<', 40), ('>', 8)]:
            image = ELF32.from_bytes(elf32(endian))
            self.assertEqual(image.metadata()['machine'], machine)
            self.assertEqual(image.sections(), [])
            self.assertEqual(image.metadata()['needed'], [])

    def test_truncated_header_and_program_table(self):
        raw = elf32(segments=[(1, 256, 0x1000, b'abcd', 4)])
        for size in range(84):
            with self.subTest(size=size), self.assertRaises(ValueError):
                ELF32.from_bytes(raw[:size])
        for offset, code, value in [(42, 'H', 0), (42, 'H', 31), (28, 'I', 500),
                                     (40, 'H', 0), (20, 'I', 2), (6, 'B', 0)]:
            bad = bytearray(raw)
            struct.pack_into('<' + code, bad, offset, value)
            with self.subTest(offset=offset), self.assertRaises(ValueError):
                ELF32.from_bytes(bad)

    def test_range_must_fit_one_file_backed_segment(self):
        image = ELF32.from_bytes(elf32(segments=[(1, 256, 0x1000, b'ab', 4),
                                                          (1, 300, 0x1002, b'cd', 2)]))
        self.assertEqual(image.read(0x1000, 2), b'ab')
        for address, count in [(0x1000, 4), (0x1003, 2), (0x1004, 0), (-1, 1),
                               (0x1000, -1), (0xffffffff, 2)]:
            with self.subTest(address=address, count=count), self.assertRaises(ValueError):
                image.read(address, count)
        self.assertEqual(image.read(0x1000, 0), b'')

    def test_invalid_segment_file_bounds_and_memory_size(self):
        for at, value in [(52 + 4, 1000), (52 + 16, 1000), (52 + 20, 1)]:
            bad = bytearray(elf32(segments=[(1, 256, 0x1000, b'abcd', 4)]))
            struct.pack_into('<I', bad, at, value)
            with self.assertRaises(ValueError):
                ELF32.from_bytes(bad)

    def test_dynamic_dependency_and_interpreter_strings_in_both_endians(self):
        for endian in ('<', '>'):
            strings = b'\0libtest.so\0/lib\0'
            dynamic = b''.join(struct.pack(endian + 'II', *entry) for entry in
                               [(5, 0x1000), (10, len(strings)), (1, 1), (29, 12), (0, 0)])
            image = ELF32.from_bytes(elf32(endian, [(1, 256, 0x1000, strings, len(strings)),
                                                  (2, 320, 0, dynamic, len(dynamic)),
                                                  (3, 400, 0, b'/lib/ld.so\0', 11)]))
            metadata = image.metadata()
            self.assertEqual(metadata['needed'], ['libtest.so'])
            self.assertEqual(metadata['rpath_or_runpath'], ['/lib'])
            self.assertEqual(metadata['interpreter'], ['/lib/ld.so'])

    def test_dynamic_string_bounds_and_termination(self):
        for strings, size, reference in [(b'\0name', 5, 1), (b'\0name\0', 6, 6),
                                         (b'\0name\0', 100, 1)]:
            tags = b''.join(struct.pack('<II', *entry) for entry in
                            [(5, 0x1000), (10, size), (1, reference), (0, 0)])
            image = ELF32.from_bytes(elf32(segments=[(1, 256, 0x1000, strings, len(strings)),
                                                    (2, 320, 0, tags, len(tags))]))
            with self.assertRaises(ValueError):
                image.metadata()
        for data in (b'/lib/ld.so', b''):
            image = ELF32.from_bytes(elf32(segments=[(3, 256, 0, data, len(data))]))
            with self.assertRaises(ValueError):
                image.metadata()

    def test_malformed_dynamic_tables(self):
        for tags in [b'\1', struct.pack('<II', 1, 1),
                     struct.pack('<IIII', 1, 1, 0, 0)]:
            image = ELF32.from_bytes(elf32(segments=[(2, 256, 0, tags, len(tags))]))
            with self.assertRaises(ValueError):
                image.metadata()

    def test_relative_literal_wraps_uint32(self):
        image = ELF32.from_bytes(elf32(segments=[(1, 256, 0x1000, struct.pack('<I', 0xfffffff0), 4)]))
        self.assertEqual(image.relative_literal(16, 0x1000), 8)

    def test_audit_keeps_extended_symlinks_as_record_only(self):
        audit = load_tool('static_audit', 'ap5100-analysis/deep/static_audit.py')
        with tempfile.TemporaryDirectory() as temporary:
            root = pathlib.Path(temporary)
            (root / 'bin').mkdir()
            strings = b'\0libtest.so\0'
            tags = b''.join(struct.pack('<II', *entry) for entry in
                            [(5, 0x1000), (10, len(strings)), (1, 1), (0, 0)])
            (root / 'bin/dms').write_bytes(elf32(segments=[(1, 256, 0x1000, strings, len(strings)),
                                                        (2, 320, 0, tags, len(tags))]))
            inventory = root / 'inventory.json'
            inventory.write_text('[{"path":"lib/libtest.so","type":10,"target":"libtest.so.1"}]')
            report = audit.inspect_root(root, 'bin/dms', inventory)
            self.assertEqual(report['recorded_symlinks'], 1)
            self.assertEqual(report['direct_dependency_candidates']['libtest.so'][0]['status'],
                             'symlink_record_only')
            with self.assertRaisesRegex(ValueError, 'hash'):
                audit.verify_ap(root)


def descriptor_elf():
    image = bytearray(elf32()) + bytearray(1024)
    # ELF sections: null, ARM code, descriptor, NOBITS table, strings, symbols.
    names = b'\0vendorPayloadsInit\0gVendorPayloadsArray\0CWVendorTest\0'
    image[0x200:0x200 + len(names)] = names
    code = [0xe59f0010, 0xe59f1010, 0xe5801004, 0xe12fff1e, 0, 0, 0x2000, 0x3000]
    struct.pack_into('<8I', image, 0x100, *code)
    image[0x180:0x180 + 5] = b'test\0'
    struct.pack_into('<7I', image, 0x180 + 64, 1, 0, 0, 0, 0, 0, 0)
    symbols = [(0, 0, 0, 0, 0, 0), (1, 0x1000, 16, 2, 0, 1),
               (19, 0x2000, 772, 1, 0, 3), (40, 0x3000, 92, 1, 0, 2)]
    # Find offsets independently rather than relying on character counts above.
    symbols[2] = (names.index(b'gVendor'), 0x2000, 772, 1, 0, 3)
    symbols[3] = (names.index(b'CWVendor'), 0x3000, 92, 1, 0, 2)
    for i, entry in enumerate(symbols):
        struct.pack_into('<IIIBBH', image, 0x300 + i * 16, *entry)
    sections = [(0,) * 10,
                (0, 1, 0, 0x1000, 0x100, 32, 0, 0, 4, 0),
                (0, 1, 0, 0x3000, 0x180, 92, 0, 0, 4, 0),
                (0, 8, 0, 0x2000, 0, 772, 0, 0, 4, 0),
                (0, 3, 0, 0, 0x200, len(names), 0, 0, 1, 0),
                (0, 2, 0, 0, 0x300, len(symbols) * 16, 4, 0, 4, 16)]
    struct.pack_into('<I', image, 32, 0x400)
    struct.pack_into('<HH', image, 46, 40, len(sections))
    for i, entry in enumerate(sections):
        struct.pack_into('<10I', image, 0x400 + i * 40, *entry)
    return image


class DescriptorTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tool = load_tool('analyze_ap_elf', 'ap5100-analysis/analyze_ap_elf.py')

    def test_synthetic_initializer_registers_descriptor(self):
        report = self.tool.analyze(descriptor_elf())
        self.assertEqual(report['descriptor_count'], 1)
        self.assertEqual(report['initializer_registration_count'], 1)
        descriptor = report['descriptors'][0]
        self.assertEqual(descriptor['label'], 'test')
        self.assertEqual(descriptor['private_type_id'], 1)
        self.assertTrue(descriptor['registered_by_vendorPayloadsInit'])
        self.assertEqual(descriptor['file_offset'], '0x180')

    def test_rejects_bad_section_and_symbol_table_bounds(self):
        for at, value in [(32, 0xffff), (46, 1), (0x400 + 5 * 40 + 36, 0),
                           (0x400 + 5 * 40 + 24, 100), (0x400 + 2 * 40 + 16, 0xffff),
                           (0x300 + 16, 999)]:
            raw = descriptor_elf()
            struct.pack_into('<I' if at != 46 else '<H', raw, at, value)
            with self.subTest(at=at), self.assertRaises(ValueError):
                self.tool.analyze(raw)

    def test_refuses_unknown_conditional_and_missing_return_instructions(self):
        for code in (0x112fff1e, 0xe1a00000, 0xe5900000):
            raw = descriptor_elf()
            struct.pack_into('<I', raw, 0x100 + 12, code)
            with self.subTest(code=hex(code)), self.assertRaises(ValueError):
                self.tool.analyze(raw)

    def test_missing_required_symbols(self):
        with self.assertRaisesRegex(ValueError, 'symbols'):
            self.tool.analyze(elf32())

    def test_initializer_refuses_unknown_registers_and_unsupported_operands(self):
        for at, instruction in [(0, 0xe5df0010), (0, 0xe49f0010), (0, 0xe5bf0010),
                                 (0, 0xe59ff010), (8, 0xe5802004), (8, 0xe5801001),
                                 (8, 0xe0801102), (8, 0xe0841003)]:
            raw = descriptor_elf()
            struct.pack_into('<I', raw, 0x100 + at, instruction)
            with self.subTest(instruction=hex(instruction)), self.assertRaises(ValueError):
                self.tool.analyze(raw)
