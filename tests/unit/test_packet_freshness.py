"""Every saved packet matches its finding, and stays matched.

A packet generated once and then left behind is worse than no packet: it carries
the authority of a generated artefact while describing a finding that has since
changed. The severity corrections in this project happened after documents were
written -- twice -- so a stale packet is not hypothetical.
"""

import json
from pathlib import Path

import pytest

from kataha.core.findings import Finding
from kataha.services import packet

FINDINGS = Path("kataha/knowledge/findings")
PACKETS = Path("kataha/knowledge/packets")

def finding_files():
    return sorted(FINDINGS.glob("*.json")) if FINDINGS.exists() else []

@pytest.mark.parametrize("path", finding_files(), ids=lambda p: p.stem)
def test_saved_packet_matches_a_fresh_render(path):
    finding = Finding.from_dict(json.loads(path.read_text(encoding="utf-8")))
    fresh = packet.render(packet.build(finding)) + "\n"
    saved_path = PACKETS / (path.stem + ".md")
    assert saved_path.exists(), f"no packet for {path.stem}"
    assert saved_path.read_text(encoding="utf-8") == fresh, (
        f"{saved_path.name} is stale; regenerate with "
        f"'pipeline packet {path} --write {saved_path}'"
    )

def test_there_is_a_packet_for_every_finding():
    assert len(list(PACKETS.glob("*.md"))) == len(finding_files())
