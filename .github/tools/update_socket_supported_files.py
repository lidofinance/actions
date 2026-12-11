#!/usr/bin/env python3
"""Rewrite socket-supported-files.txt from the list of files Socket scans.

Socket writes patterns like "pnpm-lock.y{a,}ml" and "*[-.]spdx.json". The file
keeps one plain pattern per line, where "*" is the only special character.
"""
import json
import pathlib
import re
import urllib.request

URL = 'https://api.socket.dev/v0/report/supported'
TARGET = pathlib.Path(__file__).with_name('socket-supported-files.txt')


def expand(pattern):
    """Replace every {a,b} and [ab] with its alternatives."""
    group = re.search(r'\{([^{}]*)\}|\[([^\]]+)\]', pattern)
    if not group:
        return [pattern]
    options = group[1].split(',') if group[1] is not None else list(group[2])
    before, after = pattern[:group.start()], pattern[group.end():]
    return [p for option in options for p in expand(before + option + after)]


def main():
    with urllib.request.urlopen(URL, timeout=30) as response:
        supported = json.load(response)
    patterns = {p for ecosystem in supported.values() for entry in ecosystem.values()
                for p in expand(entry['pattern'])}
    TARGET.write_text('\n'.join(sorted(patterns)) + '\n')
    print(f'{len(patterns)} patterns written to {TARGET}')


if __name__ == '__main__':
    main()
