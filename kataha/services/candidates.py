"""Turn fingerprints and analog targets into reviewable candidates.

A candidate is not a finding. It is a statement of the form "this target runs
software X, and pattern P says look at X this way", plus the reason it was
proposed. Keeping that reason attached is what makes a candidate reviewable a
week later instead of a mysterious row in a table.

The service produces candidates; :mod:`kataha.services.measure` is what turns a
candidate into evidence.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from kataha.core.models import AnalogTarget, FindingStatus, Severity
from kataha.core.taxonomy import PATTERNS
from kataha.services.hunt import Fingerprint


@dataclass
class Candidate:
    title: str
    target: str
    pattern: str
    rationale: str
    severity_hint: Severity = Severity.INFO
    software: str = ""
    source_targets: list[str] = field(default_factory=list)
    status: FindingStatus = FindingStatus.CANDIDATE


# Which fingerprint tokens can plausibly be affected by which pattern. This is
# deliberately conservative: a list that fires on everything is the same as no
# list, because someone then has to read all of it.
# An edge provider says nothing about the application behind it. Listing
# cloudflare here produced spec_divergence candidates against a CDN we cannot
# see through, which is the same as having no candidate at all.
_EDGE_ONLY = {"cloudflare", "akamai", "fastly", "cloudfront", "sucuri", "imperva"}

_PATTERN_AFFINITY: dict[str, set[str]] = {
    "sibling_omission": {"nginx", "apache", "openresty", "gunicorn", "jetty", "tomcat"},
    "send_recv_asymmetry": {"nginx", "apache", "express", "gunicorn"},
    "boundary_missing": {"nginx", "apache", "openresty", "tomcat", "jetty"},
    "default_danger": {"wordpress", "drupal", "joomla", "nextjs", "react"},
    "authz_gap": {"wordpress", "drupal", "nextjs", "express", "java"},
    "spec_divergence": {"nginx", "apache", "iis"},
    "state_desync": {"nginx", "apache", "iis"},
    "error_swallowed": {"php", "java", "aspnet"},
    "null_unchecked": {"php", "java", "express", "nextjs"},
    "verify_consume_mismatch": {"java", "php", "nextjs"},
}


def from_fingerprint(
    fingerprint: Fingerprint,
    analog_targets: list[AnalogTarget] | None = None,
) -> list[Candidate]:
    """Propose candidates for one fingerprinted asset.

    Two sources are merged:

    * software the fingerprint identified, matched against pattern affinity;
    * analog targets whose repository matches the asset or whose pattern applies
      to the identified software.

    A candidate without a rationale is not emitted. If nothing justifies looking,
    the asset is not worth a round.
    """
    out: list[Candidate] = []
    # Edge providers are dropped before matching: they say nothing about the
    # origin application.
    tech = set(fingerprint.technologies) - _EDGE_ONLY
    if not tech:
        return out

    for pattern_key, affinity in _PATTERN_AFFINITY.items():
        matched = tech & affinity
        if not matched:
            continue
        pattern = PATTERNS.get(pattern_key)
        if pattern is None:
            continue
        out.append(
            Candidate(
                title=f"{pattern.name} を {fingerprint.url} で検討",
                target=fingerprint.url,
                pattern=pattern_key,
                rationale=(
                    f"fingerprint identified {', '.join(sorted(matched))}; "
                    f"{pattern.observable}"
                ),
                severity_hint=_hint(pattern_key),
                software=", ".join(sorted(matched)),
            )
        )

    for target in analog_targets or []:
        if target.pattern not in _PATTERN_AFFINITY:
            continue
        # A target with no repository came from a corpus advisory rather than a
        # specific project, so it duplicates whatever the affinity pass already
        # produced and prints a title with nothing in the middle.
        if not target.repo:
            continue
        if not _applies_to(target, fingerprint):
            continue
        out.append(
            Candidate(
                title=f"{target.pattern}: {target.repo} の類例を {fingerprint.url} で検討",
                target=fingerprint.url,
                pattern=target.pattern,
                rationale=target.hypothesis,
                severity_hint=_hint(target.pattern),
                software=", ".join(sorted(tech)),
                source_targets=[target.repo],
            )
        )

    return _dedupe(out)


def _applies_to(target: AnalogTarget, fingerprint: Fingerprint) -> bool:
    """Whether an analog target is relevant to this asset.

    A repository-wide hypothesis from the same project wins immediately. Otherwise
    the pattern has to have affinity with the software actually observed -- a
    sibling-path bug in a message broker says nothing about a PHP site.
    """
    host = fingerprint.url.split("//")[-1].split("/")[0].lower()
    if target.repo and target.repo.split("/")[-1].lower() in host:
        return True
    affinity = _PATTERN_AFFINITY.get(target.pattern, set())
    return bool(set(fingerprint.technologies) & affinity)


def _hint(pattern_key: str) -> Severity:
    if pattern_key in ("verify_consume_mismatch", "authz_gap"):
        return Severity.HIGH
    if pattern_key in ("sibling_omission", "send_recv_asymmetry", "boundary_missing"):
        return Severity.MEDIUM
    if pattern_key in ("error_swallowed", "null_unchecked", "state_desync"):
        return Severity.MEDIUM
    return Severity.LOW


def _dedupe(items: list[Candidate]) -> list[Candidate]:
    seen: set[tuple[str, str, str]] = set()
    out: list[Candidate] = []
    for c in items:
        key = (c.target, c.pattern, c.title)
        if key in seen:
            continue
        seen.add(key)
        out.append(c)
    return out
