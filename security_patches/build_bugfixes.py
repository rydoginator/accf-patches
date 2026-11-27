#!/usr/bin/env python3
"""Inventory upstream BUGFIXES, build in an isolated checkout and package Dolphin patches."""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path
from xml.etree import ElementTree as ET

from generate_patches import Dol, KNOWN_DOLS, PatchError

REVISION = 'RUUE01_00'
CLEAN_SHA1 = next(k for k, v in KNOWN_DOLS.items() if v == REVISION)
SUFFIXES = {'.c', '.cc', '.cpp', '.cxx', '.h', '.hh', '.hpp', '.hxx', '.inc', '.inl', '.s', '.asm'}
MARKER = re.compile(r'^\s*#\s*(if|ifdef|ifndef|elif|define|undef)\b(.*)$')
TOKEN = re.compile(r'\bBUGFIXES\b')
COMMENTS = re.compile(r'/\*.*?\*/|//[^\n]*|"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'', re.S)


def sha1(path: Path) -> str:
    return hashlib.sha1(path.read_bytes()).hexdigest()


def source_files(root: Path):
    for directory in ('src', 'include', 'lib', 'asm'):
        base = root / directory
        if base.is_dir():
            yield from sorted(p for p in base.rglob('*') if p.is_file() and p.suffix.lower() in SUFFIXES)


def strip_comments(source: str) -> str:
    return COMMENTS.sub(lambda m: ''.join('\n' if c == '\n' else ' ' for c in m[0])
                        if m[0].startswith(('/',)) else m[0], source)


def audit(root: Path) -> dict:
    if not (root / 'configure.py').is_file() or not (root / 'src').is_dir():
        raise PatchError('expected a cf-decomp checkout containing configure.py and src/')
    files = []
    for path in source_files(root):
        raw = path.read_bytes()
        source = strip_comments(raw.decode('utf-8', errors='surrogateescape'))
        entries = []
        pending = ''
        start = 1
        for i, line in enumerate(source.splitlines(), 1):
            if not pending:
                start = i
            pending += line
            if pending.endswith('\\'):
                pending = pending[:-1] + ' '
                continue
            match = MARKER.match(pending)
            if match and TOKEN.search(match[2]):
                entries.append({'line': start, 'directive': match[1], 'expression': match[2].strip()})
            pending = ''
        if entries:
            files.append({'path': path.relative_to(root).as_posix(), 'sha1': hashlib.sha1(raw).hexdigest(),
                          'directives': entries})
    if not files:
        raise PatchError('no BUGFIXES directives found; wrong or incomplete checkout')
    return {'revision': REVISION, 'files': files,
            'conditional_count': sum(e['directive'] in ('if', 'ifdef', 'ifndef', 'elif')
                                     for f in files for e in f['directives']),
            'status': 'source-inventory-only'}


def write_json(path: Path, value: dict):
    path.write_text(json.dumps(value, indent=2, sort_keys=True, ensure_ascii=True) + '\n', encoding='utf-8')


def run(args: list[str], cwd: Path, capture: bool = False) -> str:
    print('+ ' + subprocess.list2cmdline(args), file=sys.stderr)
    result = subprocess.run(args, cwd=cwd, check=True, text=True, encoding='utf-8', errors='replace',
                            stdout=subprocess.PIPE if capture else None)
    return result.stdout or ''


def enable_config(path: Path):
    # Inject immediately before the generator call, after all flag lists have been assembled.
    # This changes every compiler object's effective flags, including per-object overrides.
    source = path.read_text(encoding='utf-8')
    matches = list(re.finditer(r'(?m)^([ \t]*)generate_build\(config\)[ \t]*(?:#.*)?$', source))
    if len(matches) != 1 or 'ACCF_UPSTREAM_BUGFIXES' in source:
        raise PatchError('configure.py generator call did not match expected template; review manually')
    match = matches[0]
    indent = match[1]
    lines = [
        '# ACCF_UPSTREAM_BUGFIXES',
        'for _bugfix_lib in config.libs:',
        '    _bugfix_lib["cflags"] = [*(_bugfix_lib.get("cflags") or []), "-DBUGFIXES=1"]',
        '    for _bugfix_obj in _bugfix_lib["objects"]:',
        '        if _bugfix_obj.options.get("cflags") is not None:',
        '            _bugfix_obj.options["cflags"] = [*_bugfix_obj.options["cflags"], "-DBUGFIXES=1"]',
    ]
    source = source[:match.start()] + ''.join(indent + line + '\n' for line in lines) + source[match.start():]
    compile(source, str(path), 'exec')
    path.write_text(source, encoding='utf-8')


def prepare(source: Path, work: Path) -> dict:
    source, work = source.resolve(), work.resolve()
    if work.exists() or source == work or source in work.parents or work in source.parents:
        raise PatchError('work must be a new directory outside the source checkout')
    inventory = audit(source)
    if not inventory['conditional_count']:
        raise PatchError('no conditional BUGFIXES branches found')
    if any(e['directive'] in ('define', 'undef') for f in inventory['files'] for e in f['directives']):
        raise PatchError('source defines or undefines BUGFIXES itself; review macro overrides before building')
    original = source / 'orig' / REVISION
    original_dol = original / 'sys/main.dol'
    if not original_dol.is_file() or sha1(original_dol) != CLEAN_SHA1:
        raise PatchError('place the clean USA Rev 0 DOL at orig/RUUE01_00/sys/main.dol')
    rels = list((original / 'files/rels').glob('*.rel'))
    if len(rels) != 187:
        raise PatchError(f'expected 187 original REL files, found {len(rels)}')
    shutil.copytree(source, work, ignore=shutil.ignore_patterns('.git', 'build', '__pycache__', '.ninja_*',
                                                               'build.ninja', 'objdiff.json', 'compile_commands.json'))
    enable_config(work / 'configure.py')
    inventory['status'] = 'macro-configured-not-built'
    write_json(work / 'bugfix_inventory.json', inventory)
    return inventory


def find_binaries(build: Path, original_rels: Path) -> tuple[Path, dict[str, Path]]:
    dols = [p for p in build.rglob('*.dol') if p.is_file()]
    if len(dols) != 1:
        raise PatchError(f'expected exactly one rebuilt DOL in {build}, found {len(dols)}')
    names = {p.name for p in original_rels.glob('*.rel')}
    if len(names) != 187:
        raise PatchError('original REL set must contain 187 files')
    rels = {}
    for p in build.rglob('*.rel'):
        if p.name not in names:
            continue
        if p.name in rels:
            raise PatchError(f'ambiguous rebuilt REL {p.name}')
        rels[p.name] = p
    if names != rels.keys():
        raise PatchError('missing rebuilt RELs: ' + ', '.join(sorted(names - rels.keys())))
    return dols[0], rels


def rel_id(path: Path) -> int:
    data = path.read_bytes()
    if len(data) < 0x40:
        raise PatchError(f'truncated REL: {path}')
    return int.from_bytes(data[:4], 'big')


def make_xml(names: list[str]) -> str:
    root = ET.Element('wiidisc', {'version': '1'})
    ET.SubElement(root, 'id', {'game': 'RUUE', 'developer': '01', 'version': '0'})
    section = ET.SubElement(ET.SubElement(root, 'options'), 'section', {'name': 'Upstream BUGFIXES (experimental)'})
    option = ET.SubElement(section, 'option', {'name': 'Rebuilt executable and RELs', 'default': '0'})
    ET.SubElement(ET.SubElement(option, 'choice', {'name': 'Enabled'}), 'patch', {'id': 'upstream-bugfixes'})
    patch = ET.SubElement(root, 'patch', {'id': 'upstream-bugfixes'})
    ET.SubElement(patch, 'file', {'disc': 'main.dol', 'external': '/accf_bugfixes/main.dol', 'resize': 'true'})
    for name in sorted(names):
        ET.SubElement(patch, 'file', {'disc': '/rels/' + name, 'external': '/accf_bugfixes/rels/' + name, 'resize': 'true'})
    ET.indent(root, space='  ')
    return '<?xml version="1.0" encoding="UTF-8"?>\n' + ET.tostring(root, encoding='unicode') + '\n'


def package(work: Path, build: Path, out: Path):
    if out.exists():
        raise PatchError('output directory already exists; use a new directory')
    inventory = json.loads((work / 'bugfix_inventory.json').read_text(encoding='utf-8'))
    if audit(work)['files'] != inventory['files']:
        raise PatchError('BUGFIXES source changed since preparation')
    original = work / 'orig' / REVISION
    if sha1(original / 'sys/main.dol') != CLEAN_SHA1:
        raise PatchError('original DOL hash mismatch')
    dol, rels = find_binaries(build, original / 'files/rels')
    Dol(dol.read_bytes())
    if sha1(dol) == CLEAN_SHA1:
        raise PatchError('rebuilt DOL is identical to vanilla; macro may not have been enabled')
    for name, path in rels.items():
        if rel_id(path) != rel_id(original / 'files/rels' / name):
            raise PatchError(f'REL module ID mismatch: {name}')
    # All RELs are deliberately included, even if unchanged, because a relink can shift DOL symbols.
    payload = out / 'accf_bugfixes'
    (payload / 'rels').mkdir(parents=True)
    (out / 'riivolution').mkdir()
    shutil.copyfile(dol, payload / 'main.dol')
    for name, path in rels.items():
        shutil.copyfile(path, payload / 'rels' / name)
    (out / 'riivolution' / 'ACCF_BUGFIXES.xml').write_text(make_xml(list(rels)), encoding='utf-8')
    inventory['status'] = 'experimental-rebuilt-artifacts-runtime-and-coverage-unverified'
    inventory['output_sha1'] = {'main.dol': sha1(dol), **{'rels/' + n: sha1(p) for n, p in sorted(rels.items())}}
    write_json(out / 'bugfix_inventory.json', inventory)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='command', required=True)
    a = sub.add_parser('audit'); a.add_argument('--decomp', type=Path, required=True); a.add_argument('--output', type=Path)
    p = sub.add_parser('prepare'); p.add_argument('--decomp', type=Path, required=True); p.add_argument('--work', type=Path, required=True)
    b = sub.add_parser('build'); b.add_argument('--work', type=Path, required=True); b.add_argument('--ninja', default='ninja')
    q = sub.add_parser('package'); q.add_argument('--work', type=Path, required=True); q.add_argument('--build-dir', type=Path); q.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    try:
        if args.command == 'audit':
            value = audit(args.decomp)
            if args.output: write_json(args.output, value)
            else: print(json.dumps(value, indent=2))
        elif args.command == 'prepare':
            value = prepare(args.decomp, args.work)
            print(f"Prepared {value['conditional_count']} conditional directives in {len(value['files'])} files")
        elif args.command == 'build':
            work = args.work.resolve()
            if not (work / 'bugfix_inventory.json').is_file() or 'ACCF_UPSTREAM_BUGFIXES' not in (work / 'configure.py').read_text(encoding='utf-8'):
                raise PatchError('run prepare before build')
            run([sys.executable, 'configure.py', '--version', REVISION, '--non-matching'], work)
            run([args.ninja], work)
        else:
            package(args.work, args.build_dir or args.work / 'build' / REVISION, args.output)
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        print(f'error: {error}', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
