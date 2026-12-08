#!/usr/bin/env python3
"""Select affected checks using the complete source push or PR, including GCI replay.

Unknown comparisons select all declared groups; they never silently use HEAD^.
Packaging/HTTP checks are unconditional in the workflow, outside this selector.
"""
import argparse
import fnmatch
import json
import os
from pathlib import Path
import re
import subprocess


def changed_files():
    def git(*args):
        return subprocess.check_output(['git', *args], stderr=subprocess.DEVNULL, text=True).strip()

    try:
        head = git('rev-parse', 'HEAD')
        routed = os.environ.get('CI_SOURCE_CHANGE_SCOPE', '')
        event_path = os.environ.get('GITHUB_EVENT_PATH')
        event = json.loads(Path(event_path).read_text()) if event_path else {}
        pr = event.get('pull_request', {})
        if routed:
            scope = json.loads(routed)
            if scope.get('version') != 1 or scope.get('kind') != 'observed-push-v1':
                return None
            if scope.get('build_sha') != head or scope.get('source_sha') != os.environ.get('CI_SOURCE_SHA', head):
                return None
            expected_repo = os.environ.get('CI_PRIMARY_REPOSITORY')
            if expected_repo and scope.get('source_repository') != expected_repo:
                return None
            base = scope.get('base_sha')
        else:
            base = pr.get('base', {}).get('sha') or event.get('before')
        if not isinstance(base, str) or not re.fullmatch(r'[0-9a-f]{40}', base) or set(base) == {'0'}:
            return None
        git('cat-file', '-e', base + '^{commit}')
        # Native PR checkouts may be merge commits. Compare from the merge base.
        if pr and not routed:
            base = git('merge-base', base, head)
        return git('diff', '--name-only', '--no-renames', base, head).splitlines()
    except (OSError, ValueError, subprocess.CalledProcessError):
        return None


def affected(paths, patterns):
    return paths is None or any(
        fnmatch.fnmatchcase(path, pattern) or path.startswith(pattern.rstrip('/') + '/')
        for path in paths for pattern in patterns)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--group', action='append', required=True, help='name=path,glob,directory/')
    args = parser.parse_args()
    paths = changed_files()
    rows = {}
    for item in args.group:
        name, patterns = item.split('=', 1)
        if not re.fullmatch(r'[a-z][a-z0-9_-]*', name):
            parser.error('invalid output name')
        rows[name] = affected(paths, patterns.split(','))
    print(json.dumps({'comparison': 'unknown' if paths is None else 'complete', 'files': paths, 'checks': rows}, indent=2))
    with open(os.environ['GITHUB_OUTPUT'], 'a') as output:
        for name, enabled in rows.items():
            output.write(f'{name}={str(enabled).lower()}\n')


if __name__ == '__main__':
    main()
