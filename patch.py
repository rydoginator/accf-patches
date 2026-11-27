#!/usr/bin/env python3
"""Generate both loader formats from a privately supplied, supported ACCF game."""
from __future__ import annotations
import argparse
import hashlib
import json
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path
from xml.etree import ElementTree as ET

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / 'security_patches'))
from generate_patches import Dol, PatchError, generate, gecko_codes, render_riivolution
from export_extended_riivolution import export
from resolve_profile import identify, resolve, description, profiles

IMAGE_EXTENSIONS = {'.iso', '.wbfs', '.rvz', '.wia', '.gcz', '.ciso', '.gcm'}


def find_dol(directory: Path) -> Path:
    candidates = sorted({p.resolve() for p in directory.rglob('main.dol') if p.is_file()})
    if len(candidates) != 1:
        raise PatchError(f'Expected one main.dol in {directory}; found {len(candidates)}. Supply the exact DOL path.')
    return candidates[0]


def read_dol(path: Path, dolphin_tool: str | None = None) -> bytes:
    if path.is_dir():
        return find_dol(path).read_bytes()
    if not path.is_file():
        raise PatchError(f'Input does not exist: {path}')
    if path.suffix.lower() == '.dol':
        return path.read_bytes()
    if path.suffix.lower() not in IMAGE_EXTENSIONS:
        raise PatchError('Provide a DOL, extracted game folder, or supported disc image.')
    executable = dolphin_tool or shutil.which('DolphinTool.exe') or shutil.which('dolphin-tool') or shutil.which('DolphinTool')
    if not executable:
        raise PatchError('DolphinTool not found. Specify --dolphin-tool or extract system data in Dolphin and supply main.dol.')
    # Extract only the DATA partition; older DolphinTool versions may lack extract.
    # The temporary directory is deleted even if extraction fails.
    with tempfile.TemporaryDirectory(prefix='accf-extract-') as tmp:
        out = Path(tmp) / 'disc'
        subprocess.run([executable, 'extract', '-i', str(path.resolve()), '-o', str(out), '-g'], check=True)
        return find_dol(out).read_bytes()


def generate_package(data: bytes, output: Path, decomp: Path | None = None) -> dict:
    profile, manifest = resolve(data, decomp)
    dol = Dol(data)
    legacy = generate(data, None, set(manifest['legacy_patches']))
    pairs = gecko_codes(legacy)
    for record in manifest['hooks']:
        addr = int(record['address'], 16)
        original = bytes.fromhex(record['original'])
        if len(original) != 4 or dol.text_at(addr, 4)[1] != original:
            raise PatchError(f"Original instruction mismatch: {record['id']}")
        offset = addr - 0x80000000
        if not 0 <= offset < 0x02000000:
            raise PatchError('Hook outside MEM1')
        pairs.append((0x20000000 | offset, int.from_bytes(original, 'big')))
        if 'body' in record:
            body = bytes.fromhex(record['body'])
            pairs.append((0xc2000000 | offset, len(body)//8))
            pairs.extend(struct.iter_unpack('>II', body))
        else:
            pairs.append((0x04000000 | offset, int(record['replacement'], 16)))
        pairs.append((0xe0000000, 0x80008000))
    xml, layout = export(manifest, render_riivolution(legacy))
    start, end = int(layout['base'], 16), int(layout['end_exclusive'], 16)
    bss, bss_size = struct.unpack_from('>II', data, 0xd8)
    if any(s.address < end and start < s.address+s.size for s in dol.sections) or (bss_size and bss < end and start < bss+bss_size):
        raise PatchError('Riivolution injection overlaps DOL sections or BSS')
    for entry in ET.fromstring(xml).findall('patch/memory'):
        if 'original' in entry.attrib:
            original = bytes.fromhex(entry.attrib['original'])
            if dol.text_at(int(entry.attrib['offset'],16), len(original))[1] != original:
                raise PatchError('Native patch original instruction mismatch')
    game = profile['game_id']
    name = f"ACCF BUGFIXES extended ({profile['label']})"
    text = ''.join(f'{x:08X} {y:08X}\n' for x,y in pairs)
    gct = b''.join(struct.pack('>II', x,y) for x,y in [(0x00d0c0de,0x00d0c0de), *pairs, (0xf0000000,0)])
    files = {
        f'riivolution/{game}_extended.xml': xml.encode(),
        f'riivolution/{game}_extended.layout.json': (json.dumps(layout,indent=2)+'\n').encode(),
        f'extended/{game}_extended.gecko.txt': text.encode(),
        f'extended/{game}.gct': gct,
        f'extended/{game}.ini': (f'[Gecko]\n${name}\n'+text+f'[Gecko_Enabled]\n${name}\n').encode(),
        'extended/extended_manifest.json': (json.dumps(manifest,indent=2)+'\n').encode(),
    }
    report = {'profile': profile['id'], 'game_id': game, 'revision': profile['revision'] if profile['verification']=='sha1' else None, 'target_revision':profile['revision'], 'dol_sha1': profile['sha1'], 'hooks': sum('body' in x for x in manifest['hooks']), 'static_edits': sum('replacement' in x for x in manifest['hooks']), 'retained_patches': manifest['legacy_patches'], 'files': sorted(files), 'verification': profile['verification'], 'compatible_profile': profile.get('compatible_profile',profile['id']), 'runtime_verified': False, 'upstream_coverage_verified': False}
    files['generation_report.json'] = (json.dumps(report,indent=2)+'\n').encode()
    # Avoid mixing a new run with an older or partial package.
    if output.exists():
        raise PatchError(f'Output already exists: {output}. Choose a new directory.')
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='.accf-stage-',dir=output.parent) as tmp:
        stage = Path(tmp)/'package'
        for name, content in files.items():
            target = stage/name
            target.parent.mkdir(parents=True,exist_ok=True)
            target.write_bytes(content)
        stage.rename(output)
    return report


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('input', type=Path, nargs='?', help='main.dol, extracted game directory, or disc image')
    parser.add_argument('--output', type=Path, default=Path('generated'), help='new output directory (default: generated)')
    parser.add_argument('--dolphin-tool', help='path to DolphinTool executable for disc image extraction')
    parser.add_argument('--decomp', type=Path, help='optional local cf-decomp checkout for build.sha1 revision catalog')
    parser.add_argument('--identify', action='store_true', help='detect supported revision without writing patches')
    parser.add_argument('--list-versions', action='store_true', help='list supported executable profiles')
    args = parser.parse_args()
    if args.list_versions:
        print(json.dumps({'profiles':profiles(args.decomp)},indent=2))
        return 0
    if args.input is None:
        parser.error('input is required unless --list-versions is specified')
    try:
        data = read_dol(args.input, args.dolphin_tool)
        profile = identify(data, args.decomp)
        print(description(profile), flush=True)
        if not args.identify:
            report = generate_package(data, args.output, args.decomp)
            if report['verification']=='instruction-signature':
                print(f"Matched {report['hooks'] + report['static_edits']} extended signatures; compatible layout: {report['compatible_profile']} (not a retail hash identification)")
            print(f"Generated {report['hooks']} hooks and both patch formats in {args.output.resolve()}")
        elif profile['id']=='CUSTOM':
            checked, _ = resolve(data, args.decomp)
            print(f"Signature-compatible layout: {checked['compatible_profile']}")
        return 0
    except (OSError, ValueError, subprocess.CalledProcessError) as exc:
        print(f'Error: {exc}',file=sys.stderr)
        return 1

if __name__ == '__main__':
    raise SystemExit(main())
