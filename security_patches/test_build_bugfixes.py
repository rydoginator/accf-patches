import tempfile
import unittest
from pathlib import Path
from xml.etree import ElementTree as ET

import build_bugfixes as b


class BugfixBuildTests(unittest.TestCase):
    def test_inventory_directives_and_comments(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'configure.py').touch()
            (root / 'src').mkdir()
            (root / 'src/net.inc').write_text('// #ifdef BUGFIXES\n/*\n#ifdef BUGFIXES\n*/\n#ifndef BUGFIXES\n#else\n#endif\n#if defined(\\\n BUGFIXES)\n#endif\n')
            (root / 'include').mkdir()
            (root / 'include/net.hpp').write_text('#ifdef BUGFIXES\n#endif\n')
            result = b.audit(root)
            self.assertEqual(result['conditional_count'], 3)
            self.assertEqual([x['line'] for x in result['files'][0]['directives']], [5, 8])
            self.assertEqual(result['status'], 'source-inventory-only')

    def test_no_directives_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'configure.py').touch()
            (root / 'src').mkdir()
            with self.assertRaises(b.PatchError): b.audit(root)

    def test_config_effective_flags(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'configure.py'
            path.write_text('if True:\n    generate_build(config)\n')
            b.enable_config(path)
            class Obj:
                def __init__(self, flags): self.options = {'cflags': flags}
            class Config: pass
            cfg = Config()
            cfg.libs = [{'cflags': ['-O4'], 'objects': [Obj(None), Obj(['-O2'])]}]
            exec(path.read_text(), {'config': cfg, 'generate_build': lambda c: None})
            self.assertEqual(cfg.libs[0]['cflags'], ['-O4', '-DBUGFIXES=1'])
            self.assertEqual(cfg.libs[0]['objects'][1].options['cflags'], ['-O2', '-DBUGFIXES=1'])
            with self.assertRaises(b.PatchError): b.enable_config(path)

    def test_xml_full_replacements(self):
        root = ET.fromstring(b.make_xml(['b.rel', 'a.rel']))
        self.assertEqual(root.find('id').attrib, {'game': 'RUUE', 'developer': '01', 'version': '0'})
        files = root.findall('patch/file')
        self.assertEqual([x.get('disc') for x in files], ['main.dol', '/rels/a.rel', '/rels/b.rel'])
        self.assertTrue(all(x.get('resize') == 'true' for x in files))

    def test_missing_modules_fail(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'orig').mkdir()
            (root / 'build').mkdir()
            (root / 'build/game.dol').touch()
            for i in range(187): (root / 'orig' / f'{i}.rel').touch()
            with self.assertRaisesRegex(b.PatchError, 'missing rebuilt RELs'):
                b.find_binaries(root / 'build', root / 'orig')


if __name__ == '__main__': unittest.main()
