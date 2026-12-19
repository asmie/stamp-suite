#!/usr/bin/env python3
"""Fetch the pinned loopback peers and only the submodules needed to build them."""
import argparse
from pathlib import Path
import re
import subprocess

if __package__:
    from . import interop_apps as apps
else:
    import interop_apps as apps


SUBMODULES = {
    'tea': ('nix', 'third_party/insta-cmd'),
    'cujo': ('qoo-c', 'third_party/CLI11', 'third_party/json'),
    'twampy': (),
    'stamplite': (),
    'arcana': (),
}


def fetch(root, name, pin):
    revision, repository = pin['revision'], pin['repository']
    if (not re.fullmatch('[a-f0-9]{40}', revision) or
            not re.fullmatch(r'https://github\.com/[\w.-]+/[\w.-]+', repository)):
        raise ValueError(f'invalid peer pin for {name}')
    source = root / name
    source.mkdir()
    print(name, repository, revision, flush=True)

    def git(*args):
        subprocess.run(['git', *args], cwd=source, check=True)

    git('init', '--quiet')
    git('remote', 'add', 'origin', repository + '.git')
    git('fetch', '--depth=1', '--no-tags', 'origin', revision)
    git('checkout', '--quiet', '--detach', revision)
    if SUBMODULES[name]:
        git('submodule', 'update', '--init', '--recursive', '--depth', '1', '--', *SUBMODULES[name])
    apps.verify_checkout(source, revision)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory', type=Path, help='New directory for peer checkouts')
    parser.add_argument('--suite', choices=('stable', 'arcana'), default='stable',
                        help='Fetch the Linux peers (default) or the FreeBSD peer')
    args = parser.parse_args()
    pins = apps.peer_pins(args.suite)
    expected = {'arcana'} if args.suite == 'arcana' else SUBMODULES.keys() - {'arcana'}
    if pins.keys() != expected:
        parser.error(f'expected pins for {", ".join(sorted(expected))}')
    args.directory.mkdir(parents=True)
    for name, pin in pins.items():
        fetch(args.directory, name, pin)


if __name__ == '__main__':
    main()
