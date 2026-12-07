import csv
import hashlib
import json
import pathlib
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]


def read_json(relative):
    return json.loads((ROOT / relative).read_text(encoding='utf-8'))


class ArtifactConsistencyTests(unittest.TestCase):
    def test_manifest_tracked_file_integrity(self):
        directory = ROOT / 'ap5100-analysis/deep'
        manifest = read_json('ap5100-analysis/deep/manifest.json')
        for name, expected in manifest['files'].items():
            with self.subTest(file=name):
                self.assertEqual(hashlib.sha256((directory / name).read_bytes()).hexdigest(), expected)
        self.assertEqual(set(manifest['shared_files']),
                         {p.relative_to(ROOT).as_posix() for p in (ROOT / 'openac_research').glob('*.py')})
        for name, expected in manifest['shared_files'].items():
            with self.subTest(file=name):
                self.assertEqual(hashlib.sha256((ROOT / name).read_bytes()).hexdigest(), expected)

    def test_protocol_csv_matches_json_and_firmware_manifest(self):
        mapping = read_json('ap5100-analysis/ap_protocol_map.json')
        manifest = read_json('ap5100-analysis/manifest.json')['ap']['dms']
        self.assertEqual(mapping['sha256'], manifest['sha256'])
        self.assertEqual(mapping['descriptor_count'], len(mapping['descriptors']))
        self.assertEqual(mapping['descriptor_count'], manifest['private_descriptor_objects'])
        self.assertEqual(sum(row['registered_by_vendorPayloadsInit'] for row in mapping['descriptors']),
                         manifest['initializer_registered_entries'])
        ids = [row['private_type_id'] for row in mapping['descriptors']]
        self.assertEqual(ids, sorted(set(ids)))
        with (ROOT / 'ap5100-analysis/ap_protocol_map.csv').open(encoding='utf-8-sig', newline='') as stream:
            rows = list(csv.DictReader(stream))
        self.assertEqual(len(rows), len(mapping['descriptors']))
        for csv_row, json_row in zip(rows, mapping['descriptors']):
            for key, value in csv_row.items():
                self.assertEqual(value, str(json_row[key]))

    def test_raw_firmware_whitelist_matches_research_evidence(self):
        from openac_research.squashfs import KNOWN_IMAGES
        ac = read_json('ac100-analysis/manifest.json')
        ap = read_json('ap5100-analysis/manifest.json')
        self.assertEqual(ac, ap['ac'])
        self.assertEqual(KNOWN_IMAGES, {ac['input']['sha256']: int(ac['rootfs']['offset'], 16),
                                       ap['ap']['sha256']: int(ap['ap']['rootfs']['offset'], 16)})


class ToolCommandTests(unittest.TestCase):
    def test_all_existing_entry_points_have_help(self):
        for relative in ('ac100-analysis/extract_firmware.py', 'ap5100-analysis/extract_firmware.py',
                         'ap5100-analysis/analyze_ap_elf.py', 'ap5100-analysis/deep/static_audit.py'):
            result = subprocess.run([sys.executable, str(ROOT / relative), '--help'],
                                    cwd=ROOT.parent, capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn('usage:', result.stdout)

    def test_elf_tools_report_missing_files_without_tracebacks_or_output(self):
        with tempfile.TemporaryDirectory() as directory:
            output = pathlib.Path(directory) / 'output'
            for script, arguments in [('ap5100-analysis/analyze_ap_elf.py', ['missing']),
                                      ('ap5100-analysis/deep/static_audit.py',
                                       ['--ap-root', 'missing-ap', '--ac-root', 'missing-ac'])]:
                result = subprocess.run([sys.executable, str(ROOT / script), *arguments,
                                         '--output', str(output)], capture_output=True, text=True)
                self.assertEqual(result.returncode, 2)
                self.assertNotIn('Traceback', result.stderr)
                self.assertFalse(output.exists())

    def test_descriptor_cli_rejects_nonmatching_hash_before_creating_output(self):
        with tempfile.TemporaryDirectory() as directory:
            input_file = pathlib.Path(directory) / 'synthetic'
            input_file.write_bytes(b'not a vendor binary')
            output = pathlib.Path(directory) / 'output'
            result = subprocess.run([sys.executable, str(ROOT / 'ap5100-analysis/analyze_ap_elf.py'),
                                     str(input_file), '--output', str(output)], capture_output=True, text=True)
            self.assertEqual(result.returncode, 2)
            self.assertIn('SHA-256', result.stderr)
            self.assertFalse(output.exists())
