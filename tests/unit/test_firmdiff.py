"""Diff two real ELF builds and report only what moved.

The fixtures are ELF files this test builds byte by byte, with code assembled by
keystone. There is no compiler on this machine, and a test that skipped `compare()`
because of that would leave the only interesting path unmeasured.
"""

import struct

import pytest

from kataha.services import firmdiff

def assemble(source: str) -> bytes:
    from keystone import KS_ARCH_ARM, KS_MODE_ARM, Ks

    ks = Ks(KS_ARCH_ARM, KS_MODE_ARM)
    encoding, _ = ks.asm(source)
    return bytes(encoding)

def build_elf(path, text: bytes) -> str:
    """A minimal ELF64 with .text and .shstrtab, enough for pyelftools to read."""
    names = b"\x00.text\x00.shstrtab\x00"
    text_name = names.index(b".text")
    strtab_name = names.index(b".shstrtab")

    ehsize = 64
    shentsize = 64
    text_off = ehsize
    strtab_off = text_off + len(text)
    shoff = strtab_off + len(names)

    ehdr = struct.pack(
        "<16sHHIQQQIHHHHHH",
        b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 8,
        1,          # e_type = ET_REL
        40,         # e_machine = EM_ARM
        1,          # e_version
        0, 0, shoff,
        0,          # e_flags
        ehsize, 0, 0, shentsize, 3, 2,
    )
    sh_null = b"\x00" * shentsize
    sh_text = struct.pack("<IIQQQQIIQQ", text_name, 1, 6, 0, text_off, len(text),
                          0, 0, 4, 0)
    sh_str = struct.pack("<IIQQQQIIQQ", strtab_name, 3, 0, 0, strtab_off, len(names),
                         0, 0, 1, 0)

    with open(path, "wb") as fh:
        fh.write(ehdr + text + names + sh_null + sh_text + sh_str)
    return str(path)

def test_identical_builds_report_no_change(tmp_path):
    text = assemble("mov r0, r1\nadd r0, r0, #1")
    a = build_elf(tmp_path / "a.elf", text)
    b = build_elf(tmp_path / "b.elf", text)
    result = firmdiff.compare(a, b)
    assert result.identical
    assert result.sections_compared == 1

def test_one_changed_instruction_is_one_change(tmp_path):
    a = build_elf(tmp_path / "a.elf", assemble("mov r0, r1\nadd r0, r0, #1"))
    b = build_elf(tmp_path / "b.elf", assemble("mov r0, r1\nadd r0, r0, #2"))
    result = firmdiff.compare(a, b, window=64)
    assert not result.identical
    assert len(result.changes) == 1
    change = result.changes[0]
    assert change.digest_before != change.digest_after
    # Same mnemonics, different operand: a patch, not a rewrite.
    assert change.similarity == 1.0
    assert change in result.by_similarity(0.6)

def test_a_rewrite_has_low_similarity(tmp_path):
    a = build_elf(tmp_path / "a.elf", assemble("mov r0, r1\nadd r0, r0, #1"))
    b = build_elf(tmp_path / "b.elf", assemble("ldr r2, [r3]\nstr r2, [r4]"))
    result = firmdiff.compare(a, b)
    assert len(result.changes) == 1
    assert result.changes[0].similarity == 0.0
    assert result.by_similarity(0.6) == []

def test_a_longer_build_reports_the_tail(tmp_path):
    short = build_elf(tmp_path / "s.elf", assemble("mov r0, r1"))
    long_ = build_elf(tmp_path / "l.elf",
                      assemble("mov r0, r1\nadd r0, r0, #1\nsub r0, r0, #1"))
    result = firmdiff.compare(short, long_)
    assert any(c.digest_before == "-" for c in result.changes)

def test_similarity_is_none_without_disassembly():
    change = firmdiff.Change(offset=0, size_before=4, size_after=4,
                             digest_before="a", digest_after="b")
    assert change.similarity is None
    assert firmdiff.Change(
        offset=0, size_before=4, size_after=4, digest_before="a", digest_after="b",
    ).similarity is None

def test_region_digest_is_stable_and_short():
    r = firmdiff.Region(offset=0, data=b"\x01\x02\x03\x04")
    assert r.size == 4
    assert r.digest() == firmdiff.Region(0, b"\x01\x02\x03\x04").digest()
    assert len(r.digest()) == 16
