"""Local validation for DOL patch planning; no network traffic is sent."""

import hashlib
import struct
import subprocess
import sys
import unittest
from pathlib import Path
from unittest.mock import patch
from xml.etree import ElementTree

import generate_patches as generator


DOL_PATH = Path(__file__).resolve().parent.parent / "main.dol"


class GeneratorTests(unittest.TestCase):
    @staticmethod
    def guard_takes_branch(compare_word: str, branch_word: str, received_size: int) -> bool:
        """Evaluate the emitted cmplwi and CR0 branch for local length cases."""
        compare = int(compare_word, 16)
        branch = int(branch_word, 16)
        assert compare >> 26 == 10 and ((compare >> 16) & 31) == 5
        assert branch >> 26 == 16
        immediate = compare & 0xFFFF
        bo = (branch >> 21) & 31
        bi = (branch >> 16) & 31
        if (bo, bi) == (12, 0):
            return received_size < immediate
        if (bo, bi) == (4, 2):
            return received_size != immediate
        raise AssertionError("unexpected condition")

    def test_branch_encoding_and_range(self):
        self.assertEqual(generator.branch(0x800DF3A8, 0x800DF3D0, (12, 0)), 0x41800028)
        with self.assertRaises(generator.PatchError):
            generator.branch(0x80000000, 0x80010000, (12, 0))

    def test_truncated_dol(self):
        with self.assertRaises(generator.PatchError):
            generator.Dol(b"\0" * 255)

    @unittest.skipUnless(DOL_PATH.is_file(), "supplied main.dol is unavailable")
    def test_pinned_dol_patch(self):
        data = DOL_PATH.read_bytes()
        if hashlib.sha1(data).hexdigest() != "c87967b9ac0a943ba04ac16d875f5f79b4c46516":
            self.skipTest("different local DOL")
        first = generator.generate(data, None, {"sync-buffer-min-size"})
        self.assertEqual(first["verification"], "sha1")
        self.assertEqual(first, generator.generate(data, None, {"sync-buffer-min-size"}))
        writes = first["patches"][0]["writes"]
        self.assertEqual(len(writes), 1)
        self.assertEqual(writes[0]["replacement"][-1], "0x41800028")
        self.assertEqual(generator.render_gecko(first),
                         "200DF394 38610008\n200DF398 93E1001C\n"
                         "200DF39C 7CBF2B78\n200DF3A0 93C10018\n"
                         "200DF3A4 7C9E2378\n200DF3A8 4BFF5B25\n"
                         "040DF394 28050002\n040DF3A8 41800028\n"
                         "E0000000 80008000\n")
        gct = generator.render_gct(first)
        self.assertEqual(gct[:8], bytes.fromhex("00D0C0DE00D0C0DE"))
        self.assertEqual(gct[-8:], bytes.fromhex("F000000000000000"))
        self.assertEqual(gct[8:-8], b"".join(
            struct.pack(">II", *pair) for pair in generator.gecko_codes(first)))
        xml = ElementTree.fromstring(generator.render_riivolution(first))
        self.assertEqual(xml.find("id").attrib,
                         {"game": "RUUE", "developer": "01", "version": "0"})
        memory = xml.findall("patch/memory")
        self.assertEqual([(item.get("offset"), item.get("original"), item.get("value"))
                          for item in memory],
                         [(write["address"], "".join(w[2:] for w in write["original"]),
                           "".join(w[2:] for w in write["replacement"])) for write in writes])
        for write in writes:
            offset = int(write["file_offset"], 16)
            self.assertEqual(struct.unpack_from(">6I", data, offset),
                             tuple(int(value, 16) for value in write["original"]))
        with self.assertRaisesRegex(generator.PatchError, "missing evidence"):
            generator.generate(data, None, {"block-frame-bounds"})
        modified = bytearray(data)
        modified[-1] ^= 1
        candidate = generator.generate(bytes(modified), None, set())
        self.assertEqual(candidate["verification"], "instruction-signature")
        self.assertEqual(next(item for item in candidate["patches"]
                              if item["id"] == "sync-buffer-min-size")["writes"], writes)
        modified[int(writes[0]["file_offset"], 16)] ^= 1
        with self.assertRaisesRegex(generator.PatchError, "instruction signature"):
            generator.generate(bytes(modified), None, set())

    @unittest.skipUnless(DOL_PATH.is_file(), "supplied main.dol is unavailable")
    def test_all_verified_patches(self):
        data = DOL_PATH.read_bytes()
        if hashlib.sha1(data).hexdigest() != "c87967b9ac0a943ba04ac16d875f5f79b4c46516":
            self.skipTest("different local DOL")
        manifest = generator.generate(data, None, set())
        self.assertEqual([item["id"] for item in manifest["patches"]], [
            "direct-item-mask-size", "direct-player-reply-min-size", "ds-save-second-copy",
            "halloween-shirt-check", "notice-add-min-size", "sync-buffer-min-size"])
        by_id = {item["id"]: item for item in manifest["patches"]}
        item = by_id["direct-item-mask-size"]["writes"][0]
        self.assertEqual(item["replacement"], [
            "0x93E1000C", "0x28050020", "0x40820020", "0x4BFFDC15"])
        self.assertEqual(generator.direct_call_target(0x800DE534, 0x4BFFDC15),
                         0x800DC148)
        reply = by_id["direct-player-reply-min-size"]["writes"][0]
        self.assertEqual(reply["replacement"], ["0x280586C9", "0x418000B0"])
        self.assertEqual(generator.branch(0x800DE7CC, 0x800DE87C, (12, 0)),
                         0x418000B0)
        for received_size, reject in ((0, True), (0x86C8, True),
                                      (0x86C9, False), (0x871D, False)):
            self.assertEqual(self.guard_takes_branch(*reply["replacement"], received_size),
                             reject)
        for received_size, reject in ((0, True), (31, True), (32, False), (33, True)):
            self.assertEqual(self.guard_takes_branch(item["replacement"][1],
                                                     item["replacement"][2], received_size),
                             reject)
        sync = by_id["sync-buffer-min-size"]["writes"][0]
        for received_size, reject in ((0, True), (1, True), (2, False), (3, False)):
            self.assertEqual(self.guard_takes_branch(sync["replacement"][0],
                                                     sync["replacement"][-1], received_size),
                             reject)
        save = by_id["ds-save-second-copy"]["writes"]
        self.assertEqual([write["address"] for write in save],
                         ["0x80085D80", "0x80085DA4"])
        self.assertTrue(all(write["replacement"] == ["0x7FA3EB78"] for write in save))
        costume = by_id["halloween-shirt-check"]["writes"][0]
        self.assertEqual(costume["replacement"], ["0xA01F0000"])
        notice = by_id["notice-add-min-size"]["writes"][0]
        self.assertEqual(notice["replacement"],
                         ["0x2805019A", "0x41800024", "0x7FE4FB78"])
        for received_size, reject in ((0, True), (0x199, True),
                                      (0x19A, False), (0x19B, False)):
            self.assertEqual(self.guard_takes_branch(notice["replacement"][0],
                                                     notice["replacement"][1], received_size),
                             reject)
        self.assertEqual(manifest, generator.generate(data, None, set()))
        for patch in manifest["patches"]:
            for write in patch["writes"]:
                offset = int(write["file_offset"], 16)
                self.assertEqual(data[offset:offset + 4 * len(write["original"])],
                                 bytes.fromhex("".join(w[2:] for w in write["original"])))
        xml = ElementTree.fromstring(generator.render_riivolution(manifest))
        self.assertEqual(len(xml.findall("patch/memory")), 7)
        self.assertEqual(len(generator.gecko_codes(manifest)), 37)
        modified = bytearray(data)
        modified[-1] ^= 1
        fuzzy = generator.generate(bytes(modified), None, set())
        self.assertEqual(fuzzy["verification"], "instruction-signature")
        self.assertEqual(fuzzy["patches"], manifest["patches"])
        only_save = generator.generate(data, None, {"ds-save-second-copy"})
        self.assertEqual(len(only_save["patches"]), 1)

    @unittest.skipUnless(DOL_PATH.is_file(), "supplied main.dol is unavailable")
    def test_mismatched_instruction_and_overlap(self):
        data = DOL_PATH.read_bytes()
        digest = hashlib.sha1(data).hexdigest()
        if digest != "c87967b9ac0a943ba04ac16d875f5f79b4c46516":
            self.skipTest("different local DOL")
        definition = generator.sync_buffer_definition(0x800DF394)
        bad = dict(definition)
        bad_original = list(definition["writes"][0]["original"])
        bad_original[0] = "0x00000000"
        bad["writes"] = [dict(definition["writes"][0], original=bad_original)]
        with patch.object(generator, "sync_buffer_definition", return_value=bad):
            with self.assertRaisesRegex(generator.PatchError, "original instructions differ"):
                generator.generate(data, None, set())
        bad["writes"] = [definition["writes"][0], definition["writes"][0]]
        with patch.object(generator, "sync_buffer_definition", return_value=bad):
            with self.assertRaisesRegex(generator.PatchError, "overlaps"):
                generator.generate(data, None, set())

    @unittest.skipUnless(DOL_PATH.is_file(), "supplied main.dol is unavailable")
    def test_command_line_formats(self):
        data = DOL_PATH.read_bytes()
        if hashlib.sha1(data).hexdigest() != "c87967b9ac0a943ba04ac16d875f5f79b4c46516":
            self.skipTest("different local DOL")
        manifest = generator.generate(data, None, set())
        script = Path(generator.__file__).resolve()
        for output_format, expected in (
            ("gecko", generator.render_gecko(manifest)),
            ("riivolution", generator.render_riivolution(manifest)),
        ):
            process = subprocess.run(
                [sys.executable, "-B", str(script), "--dol", str(DOL_PATH),
                 "--format", output_format, "--dry-run"],
                capture_output=True, text=True, check=True,
            )
            self.assertEqual(process.stdout, expected)


if __name__ == "__main__":
    unittest.main()
