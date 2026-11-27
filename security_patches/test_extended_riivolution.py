import json, struct, unittest
from pathlib import Path
from xml.etree import ElementTree as ET
from export_extended_riivolution import export, branch, BASE, END
from generate_patches import Dol
ROOT=Path(__file__).resolve().parents[1]

def destination(source, raw):
    word=struct.unpack('>I',raw)[0]
    assert word & 0xfc000003 == 0x48000000
    delta=word & 0x03fffffc
    if delta & 0x02000000: delta-=0x04000000
    return source+delta

class NativeTests(unittest.TestCase):
    def setUp(self):
        self.manifest=json.loads((ROOT/'extended/extended_manifest.json').read_text())
        self.legacy=(ROOT/'security_patches/RUUE01_00.xml').read_text()
        xml,self.layout=export(self.manifest,self.legacy)
        self.xml=xml
        self.entries={int(e.attrib['offset'],16): e.attrib for e in ET.fromstring(xml).findall('patch/memory')}
    def test_output_reproducible(self):
        self.assertEqual(self.xml,(ROOT/'riivolution/RUUE01_extended.xml').read_text())
    def test_all_hooks_and_returns(self):
        blob=bytes.fromhex(self.entries[BASE]['value'])
        self.assertEqual(len(blob),3256)
        self.assertLessEqual(BASE+len(blob),END)
        pos=0
        for item in self.manifest['hooks']:
            addr=int(item['address'],16)
            entry=self.entries[addr]
            self.assertEqual(entry['original'],item['original'])
            if 'body' in item:
                body=bytes.fromhex(item['body'])
                self.assertEqual(destination(addr,bytes.fromhex(entry['value'])),BASE+pos)
                self.assertEqual(blob[pos:pos+len(body)-4],body[:-4])
                self.assertEqual(destination(BASE+pos+len(body)-4,blob[pos+len(body)-4:pos+len(body)]),addr+4)
                pos+=len(body)
            else: self.assertEqual(entry['value'],item['replacement'])
        self.assertEqual(pos,len(blob))
    def test_retained_writes(self):
        for name in self.manifest['legacy_patches']:
            for e in ET.fromstring(self.legacy).findall(f"patch[@id='{name}']/memory"):
                self.assertEqual(self.entries[int(e.attrib['offset'],16)],e.attrib)
    @unittest.skipUnless((ROOT/'main.dol').exists(),'DOL not distributed')
    def test_clean_dol_guards(self):
        dol=Dol((ROOT/'main.dol').read_bytes())
        for addr,e in self.entries.items():
            if 'original' in e:
                original=bytes.fromhex(e['original'])
                self.assertEqual(dol.text_at(addr,len(original))[1],original)
        self.assertFalse(any(s.address < BASE+self.layout['payload_bytes'] and BASE < s.address+s.size for s in dol.sections))
    def test_invalid_branch_and_capacity(self):
        with self.assertRaises(ValueError): branch(0,0x2000000)
        with self.assertRaises(ValueError): export(self.manifest,self.legacy,END-4)
if __name__=='__main__': unittest.main()
