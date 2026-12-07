"""Restore a disposable firmware root for use ONLY inside a container/chroot."""
import argparse
import json
import pathlib
import shutil


def prepare(source, inventory, output, qemu):
    source, output = pathlib.Path(source), pathlib.Path(output)
    rows = json.loads(pathlib.Path(inventory).read_text(encoding='utf-8'))
    paths = set()
    for row in rows:
        path = pathlib.PurePosixPath(row['path'])
        if path.is_absolute() or '..' in path.parts or '\\' in row['path'] or row['path'] in paths:
            raise ValueError('Unsafe or duplicate inventory path')
        paths.add(row['path'])
    if 'qemu-static' in paths or any(path.is_symlink() for path in source.rglob('*')):
        raise ValueError('Input must be an extraction without restored symlinks')
    link_paths = {row['path'] for row in rows if row['type'] in (3, 10)}
    if any(str(parent) in link_paths for path in paths
           for parent in pathlib.PurePosixPath(path).parents):
        raise ValueError('Inventory contains a path beneath a symlink')
    shutil.copytree(source, output, symlinks=False)
    # Apply modes before restoring links; never chmod through an absolute link.
    for row in rows:
        target = output / row['path']
        if row['type'] in (1, 2, 8, 9):
            target.chmod(row['mode'] & 0o777)  # no setuid/setgid bits in the lab
    # /var is an absolute link to /tmp. Make these BEFORE restoring links.
    runtime_dirs = ['tmp/run', 'tmp/log', 'tmp/lock', 'tmp/usr/bin', 'tmp/etc']
    for directory in runtime_dirs:
        (output / directory).mkdir(parents=True, exist_ok=True)
    links = []
    for row in rows:
        if row['type'] in (3, 10):
            target = output / row['path']
            target.symlink_to(row['target'])
            links.append(row['path'])
    shutil.copy2(qemu, output / 'qemu-static')
    return dict(restored_links=len(links), runtime_directories=runtime_dirs,
                special_devices_created=False,
                binary_patches=[], firmware_init_scripts_executed=False)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source', required=True)
    parser.add_argument('--inventory', required=True)
    parser.add_argument('--output', required=True)
    parser.add_argument('--qemu', required=True)
    args = parser.parse_args()
    print(json.dumps(prepare(args.source, args.inventory, args.output, args.qemu)))


if __name__ == '__main__':
    main()
