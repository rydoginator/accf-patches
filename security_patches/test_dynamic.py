import hashlib
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import patch as cli
from generate_patches import PatchError

class DynamicTests(unittest.TestCase):
    def test_extract_folder(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            dol = root/'DATA/sys/main.dol'
            dol.parent.mkdir(parents=True)
            dol.write_bytes(b'sample')
            self.assertEqual(cli.read_dol(root), b'sample')
            self.assertEqual(cli.read_dol(dol), b'sample')
            (root/'main.dol').write_bytes(b'other')
            with self.assertRaises(PatchError): cli.read_dol(root)

    def test_disc_tool_invocation(self):
        with tempfile.TemporaryDirectory() as tmp:
            image = Path(tmp)/'my game.rvz'
            image.touch()
            def fake_run(args, check):
                self.assertEqual(args[:4], ['DolphinTool', 'extract', '-i', str(image.resolve())])
                self.assertEqual(args[-1], '-g')
                folder = Path(args[5])/'DATA/sys'
                folder.mkdir(parents=True)
                (folder/'main.dol').write_bytes(b'sample')
            with patch.object(cli.subprocess,'run',side_effect=fake_run):
                self.assertEqual(cli.read_dol(image,'DolphinTool'), b'sample')

    def test_invalid_dol_no_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)/'generated'
            with self.assertRaises(PatchError): cli.generate_package(b'not a DOL',out)
            self.assertFalse(out.exists())

    @unittest.skipUnless((ROOT/'main.dol').exists(),'DOL not distributed')
    def test_reproduce_and_accept_unrelated_modification(self):
        data = (ROOT/'main.dol').read_bytes()
        with tempfile.TemporaryDirectory() as tmp:
            out=Path(tmp)/'generated'
            report=cli.generate_package(data,out)
            self.assertEqual(report['hooks'],26)
            self.assertEqual(report['profile'],'RUUE01_00')
            for name in report['files']:
                self.assertEqual((out/name).read_bytes(), (ROOT/name).read_bytes(), name)
            with self.assertRaises(PatchError): cli.generate_package(data,out)
            mutated=bytearray(data);mutated[-1]^=1
            rejected=Path(tmp)/'rejected'
            custom=cli.generate_package(bytes(mutated),rejected)
            self.assertEqual(custom['profile'],'CUSTOM')
            self.assertEqual(custom['verification'],'instruction-signature')
            self.assertEqual(custom['dol_sha1'],hashlib.sha1(mutated).hexdigest())
            for name in ['riivolution/RUUE01_extended.xml','extended/RUUE01.gct','extended/RUUE01_extended.gecko.txt']:
                self.assertEqual((out/name).read_bytes(),(rejected/name).read_bytes())
            self.assertEqual(hashlib.sha1(data).hexdigest(),report['dol_sha1'])

    @unittest.skipUnless((ROOT/'main.dol').exists(),'DOL not distributed')
    def test_changed_patch_site_rejected(self):
        from generate_patches import Dol
        raw=bytearray((ROOT/'main.dol').read_bytes())
        offset,_=Dol(raw).text_at(0x800DE51C,4)
        raw[offset]^=1
        with tempfile.TemporaryDirectory() as tmp:
            out=Path(tmp)/'generated'
            with self.assertRaisesRegex(PatchError,'direct-item-mask'):
                cli.generate_package(bytes(raw),out)
            self.assertFalse(out.exists())

    @unittest.skipUnless((ROOT/'main.dol').exists(),'DOL not distributed')
    def test_ambiguous_signature_rejected(self):
        import json
        raw=bytearray((ROOT/'main.dol').read_bytes())
        sig=json.loads((ROOT/'profiles/RUUE01_00.signatures.json').read_text())['hooks']['mail-valid-short-circuit']
        pattern=bytes.fromhex(sig['bytes'])
        raw[0x330f60:0x330f60+len(pattern)]=pattern
        with self.assertRaisesRegex(PatchError,'mail-valid-short-circuit: 2 signature matches'):
            cli.resolve(bytes(raw))

    @unittest.skipUnless((ROOT/'main.dol').exists(),'DOL not distributed')
    def test_local_decomp_hash_catalog(self):
        raw=(ROOT/'main.dol').read_bytes()
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            file=root/'config/RUUE01_00/build.sha1'
            file.parent.mkdir(parents=True)
            file.write_text(hashlib.sha1(raw).hexdigest()+'  build/RUUE01_00/main.dol\n')
            self.assertEqual(cli.identify(raw,root)['id'],'RUUE01_00')
            file.write_text('0'*40+'  build/RUUE01_00/main.dol\n')
            with self.assertRaisesRegex(PatchError,'Conflicting'):
                cli.identify(raw,root)

    @unittest.skipUnless((ROOT/'main.dol').exists(),'DOL not distributed')
    def test_relocated_independent_hook(self):
        import json
        from generate_patches import Dol
        raw=bytearray((ROOT/'main.dol').read_bytes())
        sig=json.loads((ROOT/'profiles/RUUE01_00.signatures.json').read_text())['hooks']['mail-valid-short-circuit']
        pattern=bytes.fromhex(sig['bytes'])
        offset,_=Dol(raw).text_at(int(sig['address'],16)-sig['offset'],len(pattern))
        raw[offset:offset+len(pattern)]=b'\0'*len(pattern)
        new_offset=0x330f60
        raw[new_offset:new_offset+len(pattern)]=pattern
        _,manifest=cli.resolve(bytes(raw))
        section=next(s for s in Dol(raw).text if s.offset<=new_offset<s.offset+s.size)
        record=next(r for r in manifest['hooks'] if r['id']=='mail-valid-short-circuit')
        self.assertEqual(int(record['address'],16),section.address+new_offset-section.offset+sig['offset'])

if __name__=='__main__': unittest.main()
