"""Identify retail DOLs and find compatible patch sites in custom builds."""
from __future__ import annotations
import hashlib
import json
import re
import struct
from pathlib import Path
from generate_patches import Dol, PatchError

ROOT = Path(__file__).resolve().parents[1]
REFERENCE = 'RUUE01_00'


def profiles(decomp: Path | None = None) -> list[dict]:
    entries = json.loads((ROOT/'profiles/index.json').read_text())['profiles']
    if decomp is not None:
        config = decomp/'config'
        if not config.is_dir():
            raise PatchError(f'Decomp config directory not found: {config}')
        for path in sorted(config.glob('*/build.sha1')):
            version = path.parent.name
            if not re.fullmatch(r'RUU[EPJK]01_\d{2}', version):
                continue
            for line in path.read_text().splitlines():
                match = re.fullmatch(r'([0-9a-fA-F]{40})\s+\*?(.+)', line.strip())
                if not match or Path(match[2].replace('\\','/')).name != 'main.dol':
                    continue
                sha = match[1].lower()
                known = next((p for p in entries if p['id']==version), None)
                if known:
                    if known['sha1'] != sha:
                        raise PatchError(f'Conflicting decomp SHA-1 for {version}')
                else:
                    entries.append(dict(id=version,game_id=version[:6],revision=int(version[-2:]),sha1=sha,label=version,manifest=None,hash_source=str(path)))
    return entries


def identify(data: bytes, decomp: Path | None = None) -> dict:
    Dol(data)
    digest = hashlib.sha1(data).hexdigest()
    entries = profiles(decomp)
    matches = [p for p in entries if p['sha1']==digest]
    if len(matches)>1:
        raise PatchError('Ambiguous revision hash in catalog')
    if matches:
        return {**matches[0], 'verification':'sha1'}
    ref = next(p for p in entries if p['id']==REFERENCE)
    return {**ref, 'id':'CUSTOM', 'label':'Custom build (unknown retail revision)', 'sha1':digest, 'revision':None, 'game_id':None, 'verification':'instruction-signature'}


def description(profile: dict) -> str:
    if profile['id']=='CUSTOM':
        return f"Detected custom build (SHA-1 {profile['sha1']}); no retail hash match. Searching byte signatures."
    return f"Detected {profile['id']} ({profile['label']}); SHA-1 {profile['sha1']}"


def data_at(dol: Dol, address: int, size: int) -> bytes:
    for section in dol.sections:
        if section.contains(address,size):
            offset=section.offset+address-section.address
            return dol.data[offset:offset+size]
    raise PatchError(f'Fixed dependency outside DOL: 0x{address:08X}')


def resolve(data: bytes, decomp: Path | None = None) -> tuple[dict,dict]:
    profile = identify(data,decomp)
    if not profile['manifest']:
        raise PatchError(f"Detected {profile['id']}, but no extended patch profile has been ported to this revision")
    manifest = json.loads((ROOT/'profiles'/profile['manifest']).read_text())
    ref = json.loads((ROOT/'profiles/RUUE01_00.signatures.json').read_text())
    if manifest['dol_sha1'] != ref['reference_sha1']:
        raise PatchError('Reference manifest/signature hash mismatch')
    if profile['verification']=='sha1':
        if manifest['dol_sha1'] != profile['sha1']:
            raise PatchError('Retail profile hash mismatch')
        return profile,manifest
    dol = Dol(data)
    # Locate every site by full, aligned instruction context; not by its SHA-1 or a four-byte prologue.
    failures=[]
    for record in manifest['hooks']:
        sig = ref['hooks'][record['id']]
        matches = dol.find_text(bytes.fromhex(sig['bytes']))
        if len(matches)!=1:
            failures.append(f"{record['id']}: {len(matches)} signature matches (expected one)")
            continue
        address = matches[0]+sig['offset']
        if dol.text_at(address,4)[1] != bytes.fromhex(record['original']):
            failures.append(f"{record['id']}: original instruction differs")
            continue
        if address != int(sig['address'],16) and not sig['relocatable']:
            failures.append(f"{record['id']}: relocated to 0x{address:08X}; fixed network dependencies need porting")
            continue
        record['address']=f'0x{address:08X}'
    if failures:
        raise PatchError('Custom build signature validation failed:\n  '+'\n  '.join(failures))
    # Embedded global/table/continuation addresses cannot be inferred from a hook alone.
    if [[s.address,s.size] for s in dol.sections] != ref['layout'] or list(struct.unpack_from('>III',data,0xd8)) != ref['bss_entry']:
        raise PatchError('Custom build matched hooks but memory layout differs; fixed addresses require porting')
    for dep in ref['fixed_dependencies']:
        if hashlib.sha256(data_at(dol,dep['address'],dep['size'])).hexdigest()!=dep['sha256']:
            raise PatchError(f"Custom build matched hooks but fixed network dependency differs at 0x{dep['address']:08X}; manual port required")
    profile.update(game_id='RUUE01',revision=0,compatible_profile=REFERENCE)
    manifest.update(reference_sha1=manifest['dol_sha1'],dol_sha1=profile['sha1'],verification='instruction-signature',compatible_profile=REFERENCE)
    return profile,manifest
