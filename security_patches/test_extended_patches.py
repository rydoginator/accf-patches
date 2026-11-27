import json
import struct
import unittest
from pathlib import Path

from extended_patches import SHA1, MINIMUMS, STATIC_WRITES, build, all_hooks
from generate_patches import Dol, PatchError

ROOT = Path(__file__).resolve().parents[1]

class ExtendedTests(unittest.TestCase):
    def test_generated_gct_layout(self):
        raw=(ROOT/'extended/RUUE01.gct').read_bytes()
        words=list(struct.iter_unpack('>II',raw))
        self.assertEqual(words[0],(0x00d0c0de,0x00d0c0de))
        self.assertEqual(words[-1],(0xf0000000,0))
        manifest=json.loads((ROOT/'extended/extended_manifest.json').read_text())
        self.assertEqual(manifest['dol_sha1'], SHA1)
        addresses=set()
        for item in manifest['hooks']:
            addr=int(item['address'],16)-0x80000000
            self.assertNotIn(addr,addresses)
            addresses.add(addr)
            original=int(item['original'],16)
            i=words.index((0x20000000|addr,original))
            if 'body' in item:
                body=bytes.fromhex(item['body'])
                self.assertEqual(words[i+1],(0xc2000000|addr,len(body)//8))
                self.assertEqual(b''.join(struct.pack('>II',*p) for p in words[i+2:i+2+len(body)//8]),body)
                self.assertEqual(body[-4:],b'\0'*4)
            else:
                self.assertEqual(words[i+1],(0x04000000|addr,int(item['replacement'],16)))
        self.assertEqual(len(addresses),29)

    def test_input_hash_rejected(self):
        with self.assertRaises(PatchError): build(b'not an original DOL')

    def test_payload_minimums(self):
        self.assertEqual(MINIMUMS[0x2e],0x390)
        self.assertEqual(MINIMUMS[0x2f],0x19a)
        self.assertEqual(MINIMUMS[0x62],24)
        self.assertEqual(MINIMUMS[0x41],4)
        self.assertEqual(MINIMUMS[0x58],1)

    @unittest.skipUnless((ROOT/'main.dol').is_file(),'original DOL not distributed')
    def test_original_hook_words(self):
        d=Dol((ROOT/'main.dol').read_bytes())
        for name,(address,original,_) in {**all_hooks(d),**STATIC_WRITES}.items():
            self.assertEqual(d.text_at(address,4)[1],struct.pack('>I',original),name)

if __name__=='__main__': unittest.main()
