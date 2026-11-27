#!/usr/bin/env python3

from __future__ import annotations

import argparse
import hashlib
import json
import struct
import sys
from dataclasses import dataclass
from pathlib import Path
from xml.etree import ElementTree


# SHA-1 values published in cf-decomp's per-version config.yml files.
KNOWN_DOLS = {
    "c87967b9ac0a943ba04ac16d875f5f79b4c46516": "RUUE01_00",
    "a1ce84f78986b18c7b63c4c58b61841117f8c087": "RUUE01_01",
    "613391116da82577ffa16e8994241ca6b2e3bc83": "RUUP01_00",
    "ea332f76b84bf46e4e0d78786d7cd02bcfb95d11": "RUUP01_01",
    "d8c68954e6e4f1af8d94b60e05abaf647d6e4923": "RUUJ01_01",
    "992c2be051507b787a82938cb8ee16924ba1f775": "RUUJ01_02",
    "5f1fcabfeb2212704173ef547883bd54a251905d": "RUUK01_01",
}

# These are source-level candidates, not claims of binary patch support.
ISSUES = {
    "block-frame-bounds": (
        "callBlockHandlers",
        "Reject truncated headers, oversized block lengths, and invalid payload sizes.",
    ),
    "recv-header-bounds": (
        "onNetMgrRecv",
        "Reject invalid members, null or truncated packets, and oversized receives.",
    ),
    "sync-buffer-min-size": (
        "recvSyncBuf",
        "Reject a payload shorter than the two-byte member mask before copying or subtracting its length.",
    ),
    "direct-item-mask-size": (
        "recvDirectXferItemMask",
        "Require the exact 32-byte direct item mask before copying it.",
    ),
    "ds-save-second-copy": (
        "dDsPlayerData::selectSave",
        "Inspect the second DS save copy when testing its state and usability.",
    ),
    "halloween-shirt-check": (
        "dAcNpcNml_c::talk_c::trickClothes",
        "Check whether the shirt is valid before looking up its item data.",
    ),
    "direct-player-reply-min-size": (
        "recvDirectXferPlayerReply",
        "Reject a reply shorter than the fixed player data, Wii number, and Mii flag.",
    ),
    "notice-add-min-size": (
        "dNotice::receiveAddNotice",
        "Reject a bulletin board notice shorter than the 0x19A-byte record before copying it.",
    ),
}

# USA Rev 0 function bounds from cf-decomp's symbols.txt. They constrain extra evidence.
FUNCTION_BOUNDS = {
    "block-frame-bounds": (0x800D3BF8, 0xD0),
    "recv-header-bounds": (0x800D4260, 0x178),
    "sync-buffer-min-size": (0x800DF388, 0x60),
    "direct-item-mask-size": (0x800DE51C, 0x48),
    "ds-save-second-copy": (0x80085D3C, 0x150),
    "halloween-shirt-check": (0x80044800, 0x200),
    "direct-player-reply-min-size": (0x800DE7AC, 0xE8),
    "notice-add-min-size": (0x800ECCB4, 0x54),
}

# Exact original words are the signature; only their location is discovered.
SYNC_BUFFER_ORIGINAL = (
    0x38610008, 0x93E1001C, 0x7CBF2B78,
    0x93C10018, 0x7C9E2378, 0x4BFF5B25,
)

# Offsets are relative to the first instruction being replaced.
SYNC_BUFFER_CONTEXT = {
    -0xC: 0x9421FFE0,  # stack frame
    -0x8: 0x7C0802A6,
    -0x4: 0x90010024,
    0x18: 0x7FC4F378,  # copy source restored from r30
    0x1C: 0x38610008,  # copy destination is the two-byte mask
    0x20: 0x38A00002,  # copy overwrites both constructor-cleared bytes
    0x24: 0x481CB949,  # copy call
    0x34: 0x38DFFFFE,  # original size subtraction
    0x38: 0x4BFFCB69,  # unpack call
    0x3C: 0x80010024,  # common epilogue
    0x40: 0x83E1001C,
    0x44: 0x83C10018,
    0x48: 0x7C0803A6,
    0x4C: 0x38210020,
    0x50: 0x4E800020,
}
MASK_CLEAR_INSTRUCTIONS = (0x38000000, 0x98030000, 0x98030001, 0x4E800020)

# The accessor at 0x800DC148 only computes r3; this lets the guarded handler
# keep its incoming data pointer in r4 without the original move to r31.
ITEM_MASK_ORIGINAL = (0x93E1000C, 0x7C9F2378, 0x4BFFDC19, 0x7FE4FB78)
ITEM_MASK_CONTEXT = {
    -0xC: 0x9421FFF0, -0x8: 0x7C0802A6, -0x4: 0x90010014,
    0x10: 0x38A00020, 0x14: 0x38630001, 0x18: 0x481CC7C1,
    0x1C: 0x3BE00001, 0x20: 0x4BFFDC01, 0x24: 0x9BE30021,
    0x28: 0x83E1000C, 0x2C: 0x80010014, 0x30: 0x7C0803A6,
    0x34: 0x38210010, 0x38: 0x4E800020,
}
ITEM_MASK_ACCESSOR = (0x3C60805B, 0x38632160, 0x386300E8, 0x4E800020)

DS_SAVE_ORIGINAL = (0x7FC3F378, 0x4BFFFED5, 0x2C1F0000)
DS_SAVE_CONTEXT = {
    -0x10: 0x7C7D1B78,  # save1 is held in r29
    -0xC: 0x7FC3F378, -0x8: 0x4BFFFEE1, -0x4: 0x7C7F1B78,
    0xC: 0x40820048, 0x10: 0x2C030000, 0x14: 0x40820040,
    0x18: 0x7FC3F378, 0x1C: 0x4BFFFEED, 0x20: 0x7C7F1B78,
    0x24: 0x7FC3F378, 0x28: 0x4BFFFEE1,
}

HALLOWEEN_ORIGINAL = (0xA01C0000, 0x2800FFF1, 0x41820020)
HALLOWEEN_CONTEXT = {
    -0x7C: 0x3B9D020C,  # r28 is hat
    -0x78: 0x3BFD020A,  # r31 is shirt
    0xC: 0xA01F0000,   # shirt is used for the following lookup
    0x10: 0xB0010008,
}

PLAYER_REPLY_ORIGINAL = (0x4BFFD8F5, 0x4BFF6A05)
PLAYER_REPLY_CONTEXT = {
    -0x10: 0x93E1001C, -0xC: 0x7C9F2378,
    -0x8: 0x93C10018, -0x4: 0x7C7E1B78,
    0x8: 0x7FC3F378, 0xC: 0x48022EC1,
    0x10: 0x3CA00001, 0x14: 0x7FE4FB78,
    0x18: 0x38A586C0, 0x1C: 0x481CC51D,
    0xB4: 0x83E1001C, 0xB8: 0x83C10018,
}
PLAYER_REPLY_UNUSED_ACCESSOR = (0x3C60805B, 0x38632160, 0x4E800020)
PLAYER_REPLY_UNUSED_GET = (0x88630000, 0x4E800020)

NOTICE_ADD_ORIGINAL = (0x4802DFE9, 0x7FE4FB78, 0x38610008)
NOTICE_ADD_CONTEXT = {
    -0x18: 0x9421FE50, -0x14: 0x7C0802A6,
    -0x10: 0x900101B4, -0xC: 0x38610008,
    -0x8: 0x93E101AC, -0x4: 0x7C9F2378,
    0xC: 0x38A0019A, 0x10: 0x481BE025,
    0x14: 0x38610008, 0x18: 0x4BFFF011,
    0x1C: 0x38610008, 0x20: 0x3880FFFF,
    0x24: 0x4802DFD9, 0x28: 0x800101B4,
    0x2C: 0x83E101AC, 0x30: 0x7C0803A6,
    0x34: 0x382101B0, 0x38: 0x4E800020,
}
NOTICE_CONSTRUCTOR = (0x38000000, 0xB0030194, 0x98030196,
                      0x98030197, 0x4E800020)


class PatchError(ValueError):
    pass


@dataclass(frozen=True)
class Section:
    offset: int
    address: int
    size: int

    def contains(self, address: int, size: int) -> bool:
        return self.address <= address and address + size <= self.address + self.size


class Dol:
    def __init__(self, data: bytes):
        if len(data) < 0x100:
            raise PatchError("DOL header is truncated")
        self.data = data
        offsets = struct.unpack_from(">18I", data, 0)
        addresses = struct.unpack_from(">18I", data, 0x48)
        sizes = struct.unpack_from(">18I", data, 0x90)
        self.text: list[Section] = []
        self.sections: list[Section] = []
        for i, (offset, address, size) in enumerate(zip(offsets, addresses, sizes)):
            if size == 0:
                continue
            if offset < 0x100 or offset + size > len(data):
                raise PatchError(f"DOL section {i} is outside the input file")
            section = Section(offset, address, size)
            self.sections.append(section)
            if i < 7:
                self.text.append(section)
        if not self.text:
            raise PatchError("DOL contains no text sections")
        for i, first in enumerate(self.sections):
            for second in self.sections[i + 1 :]:
                if first.address < second.address + second.size and second.address < first.address + first.size:
                    raise PatchError("DOL sections overlap in memory")

    def text_at(self, address: int, size: int) -> tuple[int, bytes]:
        if address & 3 or size == 0 or size & 3:
            raise PatchError(f"unaligned or empty instruction span at 0x{address:08X}")
        matches = [s for s in self.text if s.contains(address, size)]
        if len(matches) != 1:
            raise PatchError(f"0x{address:08X} is not wholly inside a DOL text section")
        offset = matches[0].offset + address - matches[0].address
        return offset, self.data[offset : offset + size]

    def find_text(self, signature: bytes) -> list[int]:
        matches = []
        for section in self.text:
            image = self.data[section.offset : section.offset + section.size]
            start = 0
            while True:
                position = image.find(signature, start)
                if position < 0:
                    break
                if (section.address + position) & 3 == 0:
                    matches.append(section.address + position)
                start = position + 1
        return matches


def word(value: object, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, str):
        raise PatchError(f"{label} must be an eight-digit hexadecimal word")
    try:
        if len(value) != 10 or not value.startswith("0x"):
            raise ValueError
        result = int(value[2:], 16)
    except ValueError as error:
        raise PatchError(f"{label} must be an eight-digit hexadecimal word") from error
    return result


def address_of(value: object, label: str) -> int:
    return word(value, label)


def branch(source: int, target: int, condition: tuple[int, int] | None = None) -> int:
    delta = target - source
    bits = 26 if condition is None else 16
    if (source | target) & 3 or not -(1 << (bits - 1)) <= delta < (1 << (bits - 1)):
        raise PatchError(f"branch from 0x{source:08X} to 0x{target:08X} is unaligned or out of range")
    if condition is None:
        return 0x48000000 | (delta & 0x03FFFFFC)
    bo, bi = condition
    if not 0 <= bo < 32 or not 0 <= bi < 32:
        raise PatchError("conditional branch BO/BI must fit five bits")
    return 0x40000000 | (bo << 21) | (bi << 16) | (delta & 0xFFFC)


def cmplwi(register: int, immediate: int) -> int:
    if not 0 <= register < 32 or not 0 <= immediate < 0x10000:
        raise PatchError("cmplwi operands are out of range")
    return (10 << 26) | (register << 16) | immediate


def direct_call_target(source: int, instruction: int) -> int:
    if instruction >> 26 != 18 or instruction & 3 != 1:
        raise PatchError(f"expected a relative direct call at 0x{source:08X}")
    displacement = instruction & 0x03FFFFFC
    if displacement & 0x02000000:
        displacement -= 0x04000000
    return source + displacement


def replacement_word(entry: object, source: int, dol: Dol) -> int:
    if isinstance(entry, str):
        value = word(entry, "replacement word")
        if value >> 26 in (16, 18):
            raise PatchError("raw branch opcodes are forbidden; use a symbolic branch")
        return value
    if not isinstance(entry, dict) or entry.get("op") not in ("b", "bc"):
        raise PatchError("replacement must be a word or a symbolic b/bc branch")
    target = address_of(entry.get("target"), "branch target")
    dol.text_at(target, 4)
    if entry["op"] == "b":
        link = entry.get("link", False)
        if type(link) is not bool:
            raise PatchError("branch link flag must be boolean")
        return branch(source, target) | int(link)
    if "link" in entry:
        raise PatchError("conditional branch links are not supported")
    bo, bi = entry.get("bo"), entry.get("bi")
    if type(bo) is not int or type(bi) is not int:
        raise PatchError("conditional branch requires integer bo and bi")
    return branch(source, target, (bo, bi))


def context_matches(dol: Dol, anchor: int) -> bool:
    for relative, expected in SYNC_BUFFER_CONTEXT.items():
        try:
            _, actual = dol.text_at(anchor + relative, 4)
        except PatchError:
            return False
        if struct.unpack(">I", actual)[0] != expected:
            return False
    try:
        _, call = dol.text_at(anchor + 0x14, 4)
        constructor = direct_call_target(anchor + 0x14, struct.unpack(">I", call)[0])
        _, call = dol.text_at(constructor + 0x14, 4)
        clear = direct_call_target(constructor + 0x14, struct.unpack(">I", call)[0])
        _, body = dol.text_at(clear, 16)
    except PatchError:
        return False
    if struct.unpack(">4I", body) != MASK_CLEAR_INSTRUCTIONS:
        return False
    return True


def item_mask_context_matches(dol: Dol, anchor: int) -> bool:
    for relative, expected in ITEM_MASK_CONTEXT.items():
        try:
            _, actual = dol.text_at(anchor + relative, 4)
        except PatchError:
            return False
        if struct.unpack(">I", actual)[0] != expected:
            return False
    try:
        call_address = anchor + 8
        _, call = dol.text_at(call_address, 4)
        accessor = direct_call_target(call_address, struct.unpack(">I", call)[0])
        _, body = dol.text_at(accessor, 16)
    except PatchError:
        return False
    return struct.unpack(">4I", body) == ITEM_MASK_ACCESSOR


def ds_save_context_matches(dol: Dol, anchor: int) -> bool:
    for relative, expected in DS_SAVE_CONTEXT.items():
        try:
            _, actual = dol.text_at(anchor + relative, 4)
        except PatchError:
            return False
        if struct.unpack(">I", actual)[0] != expected:
            return False
    return True


def halloween_context_matches(dol: Dol, anchor: int) -> bool:
    for relative, expected in HALLOWEEN_CONTEXT.items():
        try:
            _, actual = dol.text_at(anchor + relative, 4)
        except PatchError:
            return False
        if struct.unpack(">I", actual)[0] != expected:
            return False
    return True


def player_reply_context_matches(dol: Dol, anchor: int) -> bool:
    for relative, expected in PLAYER_REPLY_CONTEXT.items():
        try:
            _, actual = dol.text_at(anchor + relative, 4)
        except PatchError:
            return False
        if struct.unpack(">I", actual)[0] != expected:
            return False
    try:
        first = direct_call_target(anchor, PLAYER_REPLY_ORIGINAL[0])
        second = direct_call_target(anchor + 4, PLAYER_REPLY_ORIGINAL[1])
        _, first_body = dol.text_at(first, 12)
        _, second_body = dol.text_at(second, 8)
    except PatchError:
        return False
    return (struct.unpack(">3I", first_body) == PLAYER_REPLY_UNUSED_ACCESSOR
            and struct.unpack(">2I", second_body) == PLAYER_REPLY_UNUSED_GET)


def notice_add_context_matches(dol: Dol, anchor: int) -> bool:
    for relative, expected in NOTICE_ADD_CONTEXT.items():
        try:
            _, actual = dol.text_at(anchor + relative, 4)
        except PatchError:
            return False
        if struct.unpack(">I", actual)[0] != expected:
            return False
    try:
        # The sole network wrapper tail-branches here, preserving r5 (size).
        _, wrapper = dol.text_at(0x800E001C, 4)
        wrapper_word = struct.unpack(">I", wrapper)[0]
        if wrapper_word != branch(0x800E001C, anchor - 0x18):
            return False
        constructor = direct_call_target(anchor, NOTICE_ADD_ORIGINAL[0])
        _, body = dol.text_at(constructor, 20)
    except PatchError:
        return False
    return struct.unpack(">5I", body) == NOTICE_CONSTRUCTOR


def sync_buffer_definition(anchor: int) -> dict:
    """Build the validated in-place fix at the located instruction sequence."""
    originals = [f"0x{value:08X}" for value in SYNC_BUFFER_ORIGINAL]
    replacements: list[object] = [f"0x{cmplwi(5, 2):08X}", *originals[1:-1]]
    replacements.append({"op": "bc", "bo": 12, "bi": 0,
                         "target": f"0x{anchor + 0x3C:08X}"})
    return {"id": "sync-buffer-min-size", "writes": [{
        "address": f"0x{anchor:08X}", "original": originals,
        "replacement": replacements,
    }]}


def item_mask_definition(anchor: int) -> dict:
    """Check the direct transfer length before the 32-byte copy and ready flag."""
    originals = [f"0x{value:08X}" for value in ITEM_MASK_ORIGINAL]
    accessor = direct_call_target(anchor + 8, ITEM_MASK_ORIGINAL[2])
    return {"id": "direct-item-mask-size", "writes": [{
        "address": f"0x{anchor:08X}", "original": originals,
        "replacement": [
            originals[0], f"0x{cmplwi(5, 32):08X}",
            {"op": "bc", "bo": 4, "bi": 2, "target": f"0x{anchor + 0x28:08X}"},
            {"op": "b", "target": f"0x{accessor:08X}", "link": True},
        ],
    }]}


def ds_save_definition(anchor: int) -> dict:
    """Correct both duplicated save0 arguments in the original selector."""
    return {"id": "ds-save-second-copy", "writes": [
        {"address": f"0x{anchor:08X}", "original": ["0x7FC3F378"],
         "replacement": ["0x7FA3EB78"]},
        {"address": f"0x{anchor + 0x24:08X}", "original": ["0x7FC3F378"],
         "replacement": ["0x7FA3EB78"]},
    ]}


def halloween_definition(anchor: int) -> dict:
    """Use the existing shirt pointer for the documented validity check."""
    return {"id": "halloween-shirt-check", "writes": [{
        "address": f"0x{anchor:08X}", "original": ["0xA01C0000"],
        "replacement": ["0xA01F0000"],
    }]}


def player_reply_definition(anchor: int) -> dict:
    """Use two discarded accessor calls as an early fixed-prefix length guard."""
    return {"id": "direct-player-reply-min-size", "writes": [{
        "address": f"0x{anchor:08X}",
        "original": [f"0x{value:08X}" for value in PLAYER_REPLY_ORIGINAL],
        "replacement": [f"0x{cmplwi(5, 0x86C9):08X}",
                        {"op": "bc", "bo": 12, "bi": 0,
                         "target": f"0x{anchor + 0xB4:08X}"}],
    }]}


def notice_add_definition(anchor: int) -> dict:
    """Check notice length before the fixed copy; copied bytes replace constructor zeros."""
    return {"id": "notice-add-min-size", "writes": [{
        "address": f"0x{anchor:08X}",
        "original": [f"0x{value:08X}" for value in NOTICE_ADD_ORIGINAL],
        "replacement": [
            f"0x{cmplwi(5, 0x19A):08X}",
            {"op": "bc", "bo": 12, "bi": 0,
             "target": f"0x{anchor + 0x28:08X}"},
            "0x7FE4FB78",
        ],
    }]}


def validate_write(
    dol: Dol, patch_id: str, write: dict, function_start: int,
    function_size: int, spans: list[tuple[int, int, str]],
) -> dict:
    """Check a replacement against the executable before exposing it to exporters."""
    original = write.get("original")
    replacement = write.get("replacement")
    if not isinstance(original, list) or not original or not isinstance(replacement, list):
        raise PatchError(f"{patch_id}: instruction arrays are required")
    if len(original) != len(replacement):
        raise PatchError(f"{patch_id}: replacement length differs from original")
    address = address_of(write.get("address"), f"{patch_id} address")
    count = len(original) * 4
    if address < function_start or address + count > function_start + function_size:
        raise PatchError(f"{patch_id}: write is outside its documented function")

    offset, actual = dol.text_at(address, count)
    expected = b"".join(struct.pack(">I", word(value, "original word")) for value in original)
    if actual != expected:
        raise PatchError(f"{patch_id}: original instructions differ at 0x{address:08X}")
    words = [replacement_word(item, address + 4 * index, dol)
             for index, item in enumerate(replacement)]

    # All selected patches share the same address space, including added evidence.
    for start, end, other in spans:
        if address < end and start < address + count:
            raise PatchError(f"{patch_id} overlaps {other}")
    spans.append((address, address + count, patch_id))
    return {
        "address": f"0x{address:08X}", "file_offset": f"0x{offset:08X}",
        "original": [f"0x{value:08X}" for value in struct.unpack(f">{len(original)}I", actual)],
        "replacement": [f"0x{value:08X}" for value in words],
    }


def generate(dol_bytes: bytes, evidence: object | None, selected: set[str]) -> dict:
    digest = hashlib.sha1(dol_bytes).hexdigest()
    dol = Dol(dol_bytes)
    known_revision = KNOWN_DOLS.get(digest)
    if known_revision not in (None, "RUUE01_00"):
        raise PatchError(f"no verified patches for {known_revision} (SHA-1 {digest})")
    revision = "RUUE01_00" if known_revision == "RUUE01_00" else "RUUE01_00_SIGNATURE"
    verification = "sha1" if known_revision == "RUUE01_00" else "instruction-signature"
    verified_sites = {
        "sync-buffer-min-size": (SYNC_BUFFER_ORIGINAL, 0x800DF394,
                                 context_matches, sync_buffer_definition),
        "direct-item-mask-size": (ITEM_MASK_ORIGINAL, 0x800DE528,
                                  item_mask_context_matches, item_mask_definition),
        "ds-save-second-copy": (DS_SAVE_ORIGINAL, 0x80085D80,
                                ds_save_context_matches, ds_save_definition),
        "halloween-shirt-check": (HALLOWEEN_ORIGINAL, 0x8004489C,
                                  halloween_context_matches, halloween_definition),
        "direct-player-reply-min-size": (
            PLAYER_REPLY_ORIGINAL, 0x800DE7C8,
            player_reply_context_matches, player_reply_definition),
        "notice-add-min-size": (
            NOTICE_ADD_ORIGINAL, 0x800ECCCC,
            notice_add_context_matches, notice_add_definition),
    }
    definitions = []
    for patch_id, (original, clean_address, check, define) in verified_sites.items():
        if selected and patch_id not in selected:
            continue
        if verification == "sha1":
            anchor = clean_address
            if not check(dol, anchor):
                raise PatchError(f"{patch_id}: USA Rev 0 context differs from verified instructions")
        else:
            # Unknown hashes need one exact text match and matching surrounding code.
            signature = struct.pack(f">{len(original)}I", *original)
            matches = [address for address in dol.find_text(signature) if check(dol, address)]
            if len(matches) != 1:
                raise PatchError(
                    f"{patch_id}: unverified DOL SHA-1 {digest}: expected one full "
                    f"instruction signature, found {len(matches)}")
            anchor = matches[0]
        definitions.append(define(anchor))
    # Extra evidence is accepted only for the hash-identified clean revision.
    if evidence is not None:
        if verification != "sha1":
            raise PatchError("external evidence is not accepted for signature-matched DOLs")
        if not isinstance(evidence, dict) or evidence.get("schema") != 1:
            raise PatchError("evidence must be a schema 1 JSON object")
        if evidence.get("revision") != revision or evidence.get("dol_sha1") != digest:
            raise PatchError("evidence revision or SHA-1 does not match the input DOL")
        external = evidence.get("patches")
        if not isinstance(external, list):
            raise PatchError("evidence patches must be an array")
        definitions.extend(external)
    by_id = {}
    for definition in definitions:
        if not isinstance(definition, dict) or definition.get("id") not in ISSUES:
            raise PatchError("unknown or malformed patch identifier")
        patch_id = definition["id"]
        if patch_id in by_id:
            raise PatchError(f"duplicate patch {patch_id}")
        by_id[patch_id] = definition
    if not selected:
        selected = set(by_id)
    unknown = selected - by_id.keys()
    if unknown:
        raise PatchError("missing evidence for: " + ", ".join(sorted(unknown)))
    if not selected:
        raise PatchError("no verified patches are available")
    # Validate each selected write before any output format can use it.
    patches = []
    spans = []
    for patch_id in sorted(selected):
        definition = by_id[patch_id]
        dependencies = definition.get("dependencies", [])
        if not isinstance(dependencies, list) or any(d not in selected for d in dependencies):
            raise PatchError(f"{patch_id}: missing or invalid dependency")
        if verification == "instruction-signature":
            # Externally supplied definitions are unavailable on this path.
            write_address = address_of(definition["writes"][0]["address"], "write address")
            clean_anchor = verified_sites[patch_id][1]
            clean_start = FUNCTION_BOUNDS[patch_id][0]
            function_start = write_address - (clean_anchor - clean_start)
            function_size = FUNCTION_BOUNDS[patch_id][1]
        else:
            function_start, function_size = FUNCTION_BOUNDS[patch_id]
        writes = definition.get("writes")
        if not isinstance(writes, list) or not writes:
            raise PatchError(f"{patch_id}: a nonempty writes array is required")
        validated_writes = []
        for write in writes:
            if not isinstance(write, dict):
                raise PatchError(f"{patch_id}: malformed write")
            validated_writes.append(validate_write(
                dol, patch_id, write, function_start, function_size, spans))
        function, explanation = ISSUES[patch_id]
        patches.append({
            "id": patch_id, "function": function, "explanation": explanation,
            "dependencies": sorted(dependencies), "writes": sorted(validated_writes, key=lambda w: w["address"]),
        })
    return {"format": "accf-validated-dol-writes-v1", "revision": revision,
            "verification": verification, "dol_sha1": digest, "patches": patches}


def gecko_codes(manifest: dict) -> list[tuple[int, int]]:
    """Encode guarded 32-bit RAM writes using Gecko's default MEM1 base."""
    codes: list[tuple[int, int]] = []
    for patch in manifest["patches"]:
        writes = patch["writes"]
        # Nest comparisons for the whole span so no replacement runs on a mismatch.
        for write in writes:
            address = int(write["address"], 16)
            for index, original in enumerate(write["original"]):
                offset = address + 4 * index - 0x80000000
                if not 0 <= offset < 0x02000000:
                    raise PatchError("Gecko 32-bit write address is outside MEM1")
                codes.append((0x20000000 | offset, int(original, 16)))
        # Write only changed instructions; the surrounding words are guards.
        for write in writes:
            address = int(write["address"], 16)
            for index, (original, replacement) in enumerate(zip(write["original"], write["replacement"])):
                if original == replacement:
                    continue
                offset = address + 4 * index - 0x80000000
                codes.append((0x04000000 | offset, int(replacement, 16)))
        codes.append((0xE0000000, 0x80008000))  # End conditions and reset the base.
    return codes


def render_gecko(manifest: dict) -> str:
    """Return code lines suitable for a Gecko code editor."""
    return "".join(f"{first:08X} {second:08X}\n" for first, second in gecko_codes(manifest))


def render_gct(manifest: dict) -> bytes:
    """Wrap the Gecko code lines in a binary GCT header and terminator."""
    pairs = [(0x00D0C0DE, 0x00D0C0DE), *gecko_codes(manifest),
             (0xF0000000, 0)]
    return b"".join(struct.pack(">II", first, second) for first, second in pairs)


def render_riivolution(manifest: dict) -> str:
    """Use one original-checked memory element per validated instruction span."""
    if manifest["revision"] not in ("RUUE01_00", "RUUE01_00_SIGNATURE"):
        raise PatchError("Riivolution output is only verified for USA Rev 0")
    root = ElementTree.Element("wiidisc", {"version": "1"})
    ElementTree.SubElement(root, "id", {"game": "RUUE", "developer": "01", "version": "0"})
    options = ElementTree.SubElement(root, "options")
    section = ElementTree.SubElement(options, "section", {"name": "Network security"})
    option = ElementTree.SubElement(section, "option", {"name": "ACCF security patches", "default": "0"})
    choice = ElementTree.SubElement(option, "choice", {"name": "Enabled"})
    for patch in manifest["patches"]:
        ElementTree.SubElement(choice, "patch", {"id": patch["id"]})
        body = ElementTree.SubElement(root, "patch", {"id": patch["id"]})
        for write in patch["writes"]:
            # Riivolution compares the entire original span before replacing it.
            ElementTree.SubElement(body, "memory", {
                "offset": write["address"],
                "value": "".join(value[2:] for value in write["replacement"]),
                "original": "".join(value[2:] for value in write["original"]),
            })
    ElementTree.indent(root, space="  ")
    return '<?xml version="1.0" encoding="UTF-8"?>\n' + ElementTree.tostring(root, encoding="unicode") + "\n"


def render_output(manifest: dict, output_format: str) -> str | bytes:
    """Keep serialization separate from DOL validation and CLI file handling."""
    if output_format == "manifest":
        return json.dumps(manifest, sort_keys=True, indent=2) + "\n"
    if output_format == "gecko":
        return render_gecko(manifest)
    if output_format == "gct":
        return render_gct(manifest)
    return render_riivolution(manifest)


def emit_output(output: str | bytes, path: Path | None, dry_run: bool) -> None:
    """Dry runs never write files; binary GCTs require an explicit destination."""
    if path is not None and not dry_run:
        if isinstance(output, bytes):
            path.write_bytes(output)
        else:
            path.write_text(output, encoding="utf-8", newline="\n")
        return
    if isinstance(output, bytes):
        if not dry_run:
            raise PatchError("GCT output requires --output")
        sys.stdout.write(output.hex().upper() + "\n")
    else:
        sys.stdout.write(output)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dol", type=Path, help="original main.dol")
    parser.add_argument("--evidence", type=Path, help="optional reviewed instruction evidence JSON")
    parser.add_argument("--patch", action="append", choices=sorted(ISSUES), default=[])
    parser.add_argument("--format", choices=("manifest", "gecko", "gct", "riivolution"),
                        default="manifest", help="output format")
    parser.add_argument("--output", type=Path, help="output file; stdout by default for text")
    parser.add_argument("--dry-run", action="store_true", help="validate and print without writing a file")
    parser.add_argument("--list", action="store_true", help="list verified fixes and source candidates")
    args = parser.parse_args()
    if args.list:
        for patch_id, (function, explanation) in sorted(ISSUES.items()):
            if patch_id in ("block-frame-bounds", "recv-header-bounds"):
                status = "candidate"
            elif patch_id in ("direct-item-mask-size", "direct-player-reply-min-size", "notice-add-min-size", "sync-buffer-min-size"):
                status = "partial; binary-site validated"
            else:
                status = "binary-site validated"
            print(f"{patch_id} [{status}]: {function}: {explanation}")
        return 0
    if not args.dol:
        parser.error("--dol is required to generate patches")
    try:
        evidence = json.loads(args.evidence.read_text(encoding="utf-8")) if args.evidence else None
        manifest = generate(args.dol.read_bytes(), evidence, set(args.patch))
        emit_output(render_output(manifest, args.format), args.output, args.dry_run)
        return 0
    except (PatchError, OSError, json.JSONDecodeError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
