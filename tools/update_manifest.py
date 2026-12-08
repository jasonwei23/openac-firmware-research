"""Refresh tracked research-tool hashes; never change firmware evidence."""
import hashlib
import json
import pathlib


def main():
    root = pathlib.Path(__file__).resolve().parents[1]
    directory = root / 'ap5100-analysis/deep'
    path = directory / 'manifest.json'
    manifest = json.loads(path.read_text(encoding='utf-8'))
    for name in manifest['files']:
        manifest['files'][name] = hashlib.sha256((directory / name).read_bytes()).hexdigest()
    manifest['shared_files'] = {
        str(file.relative_to(root)).replace('\\', '/'): hashlib.sha256(file.read_bytes()).hexdigest()
        for file in sorted((root / 'openac_research').glob('*.py'))
    }
    manifest['tooling_revision'] = 'offline-tools-ci-2'
    path.write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')


if __name__ == '__main__':
    main()
