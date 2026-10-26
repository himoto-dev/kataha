"""Compare two builds of the same binary and find what changed.

The technique this exists for: a vendor ships v1 and later v2. The advisory names a
function, or names nothing at all. Diffing the two builds shows which code moved, and
the code that moved is where the fix is -- which is also where the *unfixed* sibling
usually still is.

Two rules keep the result honest:

* A difference is reported with its offset and the instructions on both sides, never
  as a verdict. "This changed" is measurable; "this is a vulnerability" is not.
* Similarity is computed on normalised instruction mnemonics, so a re-encoded branch
  or a shifted address does not read as a change. Otherwise every build looks entirely
  different and the diff says nothing.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field

# Section names that carry no code. Comparing them produces noise, and noise in a
# diff is worse than a shorter diff.
SKIP_SECTIONS = (".comment", ".note", ".debug", ".symtab", ".strtab", ".shstrtab")

@dataclass(frozen=True)
class Region:
    """A run of bytes, identified by where it sits in the file."""

    offset: int
    data: bytes

    @property
    def size(self) -> int:
        return len(self.data)

    def digest(self) -> str:
        return hashlib.sha256(self.data).hexdigest()[:16]

@dataclass(frozen=True)
class Change:
    """One place the two builds differ, with evidence on both sides."""

    offset: int
    size_before: int
    size_after: int
    digest_before: str
    digest_after: str
    # Filled by the disassembler when one is available.
    mnemonics_before: tuple[str, ...] = ()
    mnemonics_after: tuple[str, ...] = ()

    @property
    def similarity(self) -> float | None:
        """Share of mnemonics in common, or None when not disassembled."""
        if not self.mnemonics_before and not self.mnemonics_after:
            return None
        before = set(self.mnemonics_before)
        after = set(self.mnemonics_after)
        if not before and not after:
            return None
        return len(before & after) / len(before | after)

@dataclass
class DiffResult:
    before: str
    after: str
    changes: list[Change] = field(default_factory=list)
    sections_compared: int = 0
    sections_skipped: list[str] = field(default_factory=list)

    @property
    def identical(self) -> bool:
        return not self.changes

    def by_similarity(self, threshold: float = 0.6) -> list[Change]:
        """Changes that kept most of their instructions: a patch, not a rewrite."""
        out = []
        for c in self.changes:
            s = c.similarity
            if s is not None and s >= threshold:
                out.append(c)
        return out

def _load_sections(path: str) -> dict[str, bytes]:
    from elftools.elf.elffile import ELFFile

    with open(path, "rb") as fh:
        elf = ELFFile(fh)
        out: dict[str, bytes] = {}
        for section in elf.iter_sections():
            name = section.name
            if not name.startswith((".text", ".rodata", ".data", ".init", ".fini")):
                continue
            if any(name.startswith(s) for s in SKIP_SECTIONS):
                continue
            data = section.data()
            if data:
                out[name] = data
        return out

def _disassemble(data: bytes, arch: str = "arm", thumb: bool = False) -> tuple[str, ...]:
    try:
        from capstone import CS_ARCH_ARM, CS_ARCH_ARM64, CS_MODE_ARM, CS_MODE_THUMB, Cs
    except Exception:
        return ()
    if arch == "arm64":
        md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    else:
        md = Cs(CS_ARCH_ARM, CS_MODE_THUMB if thumb else CS_MODE_ARM)
    md.detail = False
    # Only the mnemonic: an operand that shifts by four bytes is not a change of
    # behaviour, and comparing operands makes every build look different.
    return tuple(ins.mnemonic for ins in md.disasm(data, 0))

def compare(before_path: str, after_path: str, *, arch: str = "arm",
            thumb: bool = False, window: int = 64) -> DiffResult:
    """Compare two ELF builds section by section, in fixed-size windows.

    A window is the unit because a function rarely changes size; comparing whole
    sections would report one enormous change and locate nothing.
    """
    before = _load_sections(before_path)
    after = _load_sections(after_path)
    result = DiffResult(before=before_path, after=after_path)

    for name in sorted(set(before) & set(after)):
        a, b = before[name], after[name]
        result.sections_compared += 1
        limit = min(len(a), len(b))
        for start in range(0, limit, window):
            ra = Region(start, a[start:start + window])
            rb = Region(start, b[start:start + window])
            if ra.data == rb.data:
                continue
            result.changes.append(Change(
                offset=start,
                size_before=ra.size,
                size_after=rb.size,
                digest_before=ra.digest(),
                digest_after=rb.digest(),
                mnemonics_before=_disassemble(ra.data, arch, thumb),
                mnemonics_after=_disassemble(rb.data, arch, thumb),
            ))
        if len(a) != len(b):
            result.changes.append(Change(
                offset=limit,
                size_before=len(a) - limit,
                size_after=len(b) - limit,
                digest_before="-",
                digest_after="-",
            ))

    for name in sorted(set(before) ^ set(after)):
        result.sections_skipped.append(name)
    return result
