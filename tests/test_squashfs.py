import importlib.util
import pathlib
import struct
import subprocess
import sys
import tempfile
import unittest

from fixtures import squashfs
from openac_research.squashfs import SquashFS, decompress

ROOT = pathlib.Path(__file__).resolve().parents[1]


class ExtractionTests(unittest.TestCase):
    def extract(self, raw):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        output = pathlib.Path(temporary.name) / 'result'
        records = SquashFS(raw).extract(output)
        return output, records

    def test_regular_and_extended_files_with_metadata_and_data_compression(self):
        for compress_meta in (False, True):
            for compress_data in (False, True):
                for extended in (False, True):
                    with self.subTest(meta=compress_meta, data=compress_data, extended=extended):
                        raw = squashfs([('basic', 2, b'hello', 'block'),
                                        ('extended', 9, b'world', 'block')],
                                       compressed_meta=compress_meta, compressed_data=compress_data,
                                       extended_root=extended)
                        output, records = self.extract(raw)
                        self.assertEqual((output / 'rootfs/basic').read_bytes(), b'hello')
                        self.assertEqual((output / 'rootfs/extended').read_bytes(), b'world')
                        self.assertEqual([x['path'] for x in records], ['', 'basic', 'extended'])
                        self.assertTrue((output / 'inventory.json').is_file())

    def test_fragments_sparse_and_empty_files(self):
        for compressed in (False, True):
            raw = squashfs([('fragment', 2, b'fragment data', 'fragment'),
                            ('extended', 9, b'extended fragment', 'fragment'),
                            ('sparse', 2, bytes(4096), 'sparse'),
                            ('empty', 2, b'', 'block')], compressed_data=compressed)
            output, _ = self.extract(raw)
            for name, expected in [('fragment', b'fragment data'), ('extended', b'extended fragment'),
                                   ('sparse', bytes(4096)), ('empty', b'')]:
                self.assertEqual((output / 'rootfs' / name).read_bytes(), expected)

    def test_special_inodes_are_records_only(self):
        entries = [('node' + str(typ), typ, b'/outside/target', 'block')
                   for typ in (3, 4, 5, 6, 7, 10, 11, 12, 13, 14)]
        output, records = self.extract(squashfs(entries))
        self.assertEqual(list((output / 'rootfs').iterdir()), [])
        self.assertEqual(len(records), 11)
        self.assertEqual(records[1]['target'], '/outside/target')
        self.assertEqual(records[6]['target'], '/outside/target')

    def test_existing_output_is_never_overwritten(self):
        with tempfile.TemporaryDirectory() as directory:
            sentinel = pathlib.Path(directory) / 'keep'
            sentinel.write_bytes(b'original')
            with self.assertRaises(FileExistsError):
                SquashFS(squashfs()).extract(directory)
            self.assertEqual(sentinel.read_bytes(), b'original')

    def test_bad_header_and_truncated_images(self):
        raw = squashfs([('file', 2, b'data', 'block')])
        for size in range(len(raw)):
            with self.subTest(size=size), self.assertRaises(ValueError):
                SquashFS(raw[:size])
        for at, fmt, value in [(0, '<I', 0), (20, '<H', 1), (28, '<H', 3),
                               (12, '<I', 3000), (40, '<Q', 95)]:
            altered = bytearray(raw)
            struct.pack_into(fmt, altered, at, value)
            with self.subTest(at=at), self.assertRaises(ValueError):
                SquashFS(altered)

    def test_path_traversal_and_duplicate_names(self):
        for name in (b'.', b'..', b'../escape', b'/absolute', b'a/b', b'a\\b', b'a\0b'):
            with self.subTest(name=name), self.assertRaises(ValueError):
                self.extract(squashfs([(name, 2, b'x', 'block')]))
        with self.assertRaises(ValueError):
            self.extract(squashfs([('same', 2, b'a', 'block'), ('same', 2, b'b', 'block')]))

    def test_directory_cycle_and_non_directory_root(self):
        raw = bytearray(squashfs([('loop', 2, b'x', 'block')]))
        image = SquashFS(raw)
        # First directory entry now refers to the root inode.
        struct.pack_into('<H', raw, image.dirbase + 2 + 12, 0)
        with self.assertRaisesRegex(ValueError, 'cycle'):
            self.extract(raw)
        raw = bytearray(squashfs())
        struct.pack_into('<H', raw, SquashFS(raw).inodebase + 2, 6)
        with self.assertRaisesRegex(ValueError, 'root'):
            self.extract(raw)

    def test_invalid_metadata_and_directory_lengths(self):
        raw = bytearray(squashfs([('name', 2, b'x', 'block')]))
        image = SquashFS(raw)
        for at, value in [(image.inodebase, 0), (image.dirbase + 2 + 18, 255)]:
            bad = raw.copy()
            struct.pack_into('<H', bad, at, value)
            with self.subTest(at=at), self.assertRaises(ValueError):
                self.extract(bad)

    def test_metadata_cross_block_read(self):
        image = SquashFS(squashfs())
        image.data += struct.pack('<H', 0x8003) + b'abc' + struct.pack('<H', 0x8003) + b'def'
        start = image.bytes_used
        self.assertEqual(image.readmeta(start, 2, 4), b'cdef')
        with self.assertRaises(ValueError):
            image.readmeta(start, 0, 7)

    def test_bad_fragment_and_block_length(self):
        raw = bytearray(squashfs([('file', 2, b'hello', 'fragment')]))
        image = SquashFS(raw)
        # Basic file inode: fragment index at body + 4.
        struct.pack_into('<I', raw, image.inodebase + 2 + 32 + 16 + 4, 5)
        with self.assertRaisesRegex(ValueError, 'Fragment'):
            self.extract(raw)
        raw = bytearray(squashfs([('file', 2, b'hello', 'block')]))
        image = SquashFS(raw)
        struct.pack_into('<I', raw, image.inodebase + 2 + 32 + 16 + 12, 6)
        with self.assertRaisesRegex(ValueError, 'length'):
            self.extract(raw)

    def test_xz_rejects_truncation_trailing_and_oversized_data(self):
        import lzma
        raw = lzma.compress(b'hello')
        self.assertEqual(decompress(raw, 5), b'hello')
        for bad, limit in [(raw[:-1], 5), (raw + b'x', 5), (raw, 4), (b'bad', 5)]:
            with self.assertRaises(ValueError):
                decompress(bad, limit)

    def test_both_extractors_import_without_parsing_arguments(self):
        for folder in ('ac100-analysis', 'ap5100-analysis'):
            spec = importlib.util.spec_from_file_location('extractor', ROOT / folder / 'extract_firmware.py')
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            self.assertTrue(callable(module.main))

    def test_extractors_help_and_unknown_hash(self):
        with tempfile.TemporaryDirectory() as directory:
            firmware = pathlib.Path(directory) / 'synthetic.bin'
            firmware.write_bytes(squashfs())
            for folder in ('ac100-analysis', 'ap5100-analysis'):
                script = ROOT / folder / 'extract_firmware.py'
                help_run = subprocess.run([sys.executable, str(script), '--help'], capture_output=True)
                self.assertEqual(help_run.returncode, 0)
                output = pathlib.Path(directory) / 'output'
                failed = subprocess.run([sys.executable, str(script), str(firmware), '--output', str(output)],
                                        capture_output=True, text=True)
                self.assertEqual(failed.returncode, 2)
                self.assertIn('SHA-256', failed.stderr)
                self.assertFalse(output.exists())
