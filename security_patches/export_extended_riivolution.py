#!/usr/bin/env python3
"""Export the extended Gecko hook manifest as native Riivolution memory patches."""
import argparse
import hashlib
import json
import struct
from pathlib import Path
from xml.etree import ElementTree as ET

BASE = 0x80001820
END = 0x80003000
SHA1 = 'c87967b9ac0a943ba04ac16d875f5f79b4c46516'
ROOT = Path(__file__).resolve().parents[1]

def branch(source, target):
    displacement = target - source
    if displacement % 4 or not -0x02000000 <= displacement < 0x02000000:
        raise ValueError('PowerPC branch out of range or unaligned')
    return struct.pack('>I', 0x48000000 | (displacement & 0x03fffffc))

def export(manifest, legacy_xml, base=BASE):
    if manifest.get('reference_sha1', manifest['dol_sha1']) != SHA1 or base < BASE or base % 4:
        raise ValueError('Unsupported revision or injection address')
    legacy = ET.fromstring(legacy_xml)
    root = ET.Element('wiidisc', version='1')
    ET.SubElement(root, 'id', game='RUUE', developer='01', version='0')
    options = ET.SubElement(root, 'options')
    section = ET.SubElement(options, 'section', name='ACCF BUGFIXES')
    option = ET.SubElement(section, 'option', name='Extended patches (USA Rev 0)', default='0')
    choice = ET.SubElement(option, 'choice', name='Enabled')
    ET.SubElement(choice, 'patch', id='extended-bugfixes')
    patch = ET.SubElement(root, 'patch', id='extended-bugfixes')
    payload = bytearray()
    sites = []
    occupied = set()
    def memory(addr, value, original=None):
        attrs = dict(offset=f'0x{addr:08X}', value=value.hex().upper())
        if original is not None:
            if len(value) != len(original): raise ValueError('Original length mismatch')
            attrs['original'] = original.hex().upper()
        span = set(range(addr, addr+len(value)))
        if occupied & span: raise ValueError('Overlapping memory patches')
        occupied.update(span)
        return ET.SubElement(patch, 'memory', attrs)
    for record in manifest['hooks']:
        address = int(record['address'], 16)
        original = bytes.fromhex(record['original'])
        if len(original) != 4 or address % 4: raise ValueError('Invalid hook site')
        if 'body' in record:
            body = bytes.fromhex(record['body'])
            if len(body) < 8 or len(body) % 8 or body[-4:] != b'\0'*4:
                raise ValueError('Invalid Gecko C2 body')
            cave = base + len(payload)
            payload.extend(body[:-4] + branch(cave + len(body)-4, address+4))
            replacement = branch(address, cave)
            sites.append(dict(id=record['id'], address=f'0x{address:08X}', cave=f'0x{cave:08X}', size=len(body)))
        else:
            replacement = bytes.fromhex(record['replacement'])
        memory(address, replacement, original)
    if base + len(payload) > END: raise ValueError('Payload exceeds reserved low memory')
    # Install payload before branch sites. No original guard on low memory: its
    # pre-boot contents are platform-dependent. Never combine with Gecko.
    blob = memory(base, payload)
    patch.remove(blob)
    patch.insert(0, blob)
    for name in manifest['legacy_patches']:
        match = legacy.find(f"patch[@id='{name}']")
        if match is None: raise ValueError(f'Missing legacy patch {name}')
        for element in match.findall('memory'):
            memory(int(element.attrib['offset'], 16), bytes.fromhex(element.attrib['value']), bytes.fromhex(element.attrib['original']))
    ET.indent(root, space='  ')
    return ET.tostring(root, encoding='unicode', xml_declaration=True)+'\n', dict(base=f'0x{base:08X}', end_exclusive=f'0x{base+len(payload):08X}', payload_bytes=len(payload), hooks=sites)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--manifest', type=Path, default=ROOT/'extended/extended_manifest.json')
    p.add_argument('--legacy', type=Path, default=ROOT/'security_patches/RUUE01_00.xml')
    p.add_argument('--output', type=Path, default=ROOT/'riivolution/RUUE01_extended.xml')
    a=p.parse_args()
    xml, layout=export(json.loads(a.manifest.read_text()), a.legacy.read_text())
    a.output.parent.mkdir(parents=True, exist_ok=True)
    a.output.write_text(xml, encoding='utf-8')
    a.output.with_suffix('.layout.json').write_text(json.dumps(layout, indent=2)+'\n')
    print(f"{len(layout['hooks'])} native hooks, {layout['payload_bytes']} bytes: {layout['base']}–{layout['end_exclusive']} (exclusive)")
if __name__ == '__main__': main()
