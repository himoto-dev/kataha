"""The pattern taxonomy Kataha hunts with.

Every pattern here earned its place: each one is the shape of a defect that was
actually found and verified in this project, not a generic vulnerability
category.  A pattern is useful only if it tells you *where to look next*, so
each carries the observable that exposes it and the traversal that finds more.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field


@dataclass(frozen=True)
class Pattern:
    key: str
    name: str
    # What you can observe in a diff or a source tree that reveals this shape.
    observable: str
    # How to walk from one instance to its siblings.
    traversal: str
    # CWEs that usually carry this shape.
    cwes: tuple[str, ...] = ()
    # Regexes over advisory prose. Deliberately narrow: a false positive here
    # sends a whole round down the wrong path.
    prose: tuple[str, ...] = ()
    weight: float = 1.0


PATTERNS: dict[str, Pattern] = {
    p.key: p
    for p in [
        Pattern(
            key="sibling_omission",
            name="Sibling path omission",
            observable=(
                "A check exists on one code path and is absent on a parallel one: "
                "two transports, two protocol front-ends, two API versions, two "
                "languages' bindings, or one function in a family of similar ones."
            ),
            traversal=(
                "Take the fix commit's changed files, enumerate every caller and "
                "every parallel implementation of the same operation, then confirm "
                "which of them reach the fixed check and which do not."
            ),
            cwes=("CWE-20", "CWE-691", "CWE-1023"),
            prose=(
                r"only (?:in|on|for) the \w+ (?:path|transport|listener|handler)",
                r"(?:not|never) (?:applied|checked|validated|enforced) (?:on|in|for)",
                r"(?:other|remaining) (?:path|route|transport|handler)s?",
                r"inconsistent(?:ly)? (?:validat|check|enforc)",
                r"one (?:code )?path",
            ),
            weight=1.4,
        ),
        Pattern(
            key="send_recv_asymmetry",
            name="Sender/receiver validation asymmetry",
            observable=(
                "One side of a protocol validates a field and the other does not, so "
                "a peer that skips the check is trusted anyway."
            ),
            traversal=(
                "For each field crossing the boundary, find the write path and the "
                "read path separately and diff their validation."
            ),
            cwes=("CWE-20", "CWE-345", "CWE-436"),
            prose=(
                r"sender|transmit",
                r"receiver|recipient|on receipt",
                r"when (?:parsing|reading|decoding) (?:the )?(?:response|reply|message)",
                r"does not (?:verify|validate) (?:the )?(?:received|incoming)",
            ),
            weight=1.4,
        ),
        Pattern(
            key="boundary_missing",
            name="Length/offset boundary not validated",
            observable=(
                "An accumulated length, index, or offset is trusted without a cutoff "
                "check, or checked in decimal but not in hex, or checked on one field "
                "but not its neighbour."
            ),
            traversal=(
                "Enumerate every numeric accumulation and every buffer write; confirm "
                "each has an upper bound and that the bound matches the allocation."
            ),
            cwes=("CWE-125", "CWE-787", "CWE-190", "CWE-400", "CWE-770", "CWE-1284"),
            prose=(
                r"out[- ]of[- ]bounds|buffer overflow|over-?read|under-?read",
                r"integer overflow|wrap(?:s|ping)? around",
                r"no (?:upper )?limit|unbounded|without (?:a )?limit",
                r"larger than (?:the )?(?:buffer|allocat)",
            ),
            weight=1.2,
        ),
        Pattern(
            key="verify_consume_mismatch",
            name="What is verified differs from what is consumed",
            observable=(
                "The element whose signature or integrity was checked is not the "
                "element the application later acts on."
            ),
            traversal=(
                "For every verification step, trace the exact node/value that was "
                "checked and confirm the consumer resolves the same one by the same rule."
            ),
            cwes=("CWE-347", "CWE-345", "CWE-436"),
            prose=(
                r"signature (?:wrapping|bypass)",
                r"verif(?:y|ied) (?:a )?different",
                r"canonicali[sz]ation",
                r"reference (?:resolution|dereference)",
            ),
            weight=1.3,
        ),
        Pattern(
            key="error_swallowed",
            name="Failure recorded but success returned",
            observable=(
                "An error is set on a context object and then ignored, so the caller "
                "receives a success return with degraded output."
            ),
            traversal=(
                "Find every error field write and check whether any reader exists; "
                "find every goto-error label and check its return value."
            ),
            cwes=("CWE-754", "CWE-703", "CWE-391"),
            prose=(
                r"ignor(?:e|es|ed) (?:the )?(?:error|return value)",
                r"silently (?:fail|truncat|drop|skip)",
                r"returns? success (?:despite|even though|when)",
                r"error (?:is )?(?:never|not) (?:checked|read|propagated)",
            ),
            weight=1.2,
        ),
        Pattern(
            key="authz_gap",
            name="Authorization enforced on one route but not its sibling",
            observable=(
                "The same class of object is protected through one API surface and "
                "exposed through another."
            ),
            traversal=(
                "List every read/write route over a resource type; confirm each carries "
                "the same authorization call, including read-only and anonymous paths."
            ),
            cwes=("CWE-862", "CWE-863", "CWE-639", "CWE-200"),
            prose=(
                r"(?:missing|absent|no) authori[sz]ation",
                r"unauthori[sz]ed (?:access|user)",
                r"(?:any|every) (?:user|authenticated user) can",
                r"privilege escalation",
            ),
            weight=1.2,
        ),
        Pattern(
            key="null_unchecked",
            name="Null/absence not checked before use",
            observable=(
                "A lookup that can legitimately return nothing is dereferenced or "
                "compared without a presence check."
            ),
            traversal=(
                "For each function that can return null/nil/None, list call sites and "
                "confirm each guards before dereference."
            ),
            cwes=("CWE-476", "CWE-690"),
            prose=(
                r"null pointer|nil pointer|null dereference|NullPointerException",
                r"undefined (?:behaviou?r|value)",
                r"crash(?:es)? (?:the )?(?:server|process|daemon)",
            ),
            weight=1.1,
        ),
        Pattern(
            key="default_danger",
            name="Default value or default-on feature enables the attack",
            observable=(
                "The defect is reachable because a setting ships enabled, or because "
                "the default limit is far above the safe value."
            ),
            traversal=(
                "For each documented limit or switch, compare the shipped default with "
                "the value the documentation claims is enforced."
            ),
            cwes=("CWE-1188", "CWE-453", "CWE-16"),
            prose=(
                r"by default|default (?:configuration|setting|value)",
                r"enabled by default|shipped with",
                r"documentation (?:states|says|claims)",
            ),
            weight=1.0,
        ),
        Pattern(
            key="spec_divergence",
            name="Implementations diverge on the same specification clause",
            observable=(
                "Two conforming implementations return different results for the same "
                "input because the spec left room, or one simply does not meet a MUST."
            ),
            traversal=(
                "Build one input corpus, run it against every implementation, and diff "
                "the outputs and the error codes."
            ),
            cwes=("CWE-436", "CWE-1158", "CWE-573"),
            prose=(
                r"does not (?:conform|comply)|non-?conform",
                r"specification (?:requires|mandates)",
                r"RFC \d+",
                r"different (?:implementations|vendors) (?:behave|interpret)",
            ),
            weight=1.0,
        ),
        Pattern(
            key="state_desync",
            name="State machine accepts an illegal transition",
            observable=(
                "A message or frame is accepted in a state where the protocol forbids "
                "it, leaving two sides with different ideas of the conversation."
            ),
            traversal=(
                "Enumerate states times message types, and test the forbidden cells "
                "rather than the happy path."
            ),
            cwes=("CWE-841", "CWE-372", "CWE-444"),
            prose=(
                r"smuggl|desync|desynchroni",
                r"out[- ]of[- ](?:order|sequence)",
                r"unexpected (?:state|message|frame)",
            ),
            weight=1.1,
        ),
    ]
}

_CWE_INDEX: dict[str, list[str]] = {}
for _p in PATTERNS.values():
    for _c in _p.cwes:
        _CWE_INDEX.setdefault(_c, []).append(_p.key)


def classify_cwe(cwe: str) -> list[str]:
    """Patterns implied by a CWE identifier alone."""
    return list(_CWE_INDEX.get((cwe or "").upper(), []))


def classify_text(text: str, threshold: float = 0.0) -> list[tuple[str, float]]:
    """Score advisory prose against every pattern.

    Returns patterns sorted by descending score. An empty list means the prose
    gave us nothing to work with, which is itself information: the advisory is
    too thin to target from and needs its fix commit read instead.
    """
    if not text:
        return []
    low = text.lower()
    scored: list[tuple[str, float]] = []
    for p in PATTERNS.values():
        hits = 0
        for rx in p.prose:
            if re.search(rx, low, re.I):
                hits += 1
        if hits:
            score = round(p.weight * (1.0 + 0.35 * (hits - 1)), 3)
            if score >= threshold:
                scored.append((p.key, score))
    scored.sort(key=lambda kv: (-kv[1], kv[0]))
    return scored


def classify(cwe_list: list[str], text: str) -> list[tuple[str, float]]:
    """Combine CWE evidence with prose evidence.

    CWE hits are floor evidence -- a CWE-476 advisory is a null-dereference
    shape whether or not the prose says so. Prose can add patterns but cannot
    erase a CWE-derived one.
    """
    scores: dict[str, float] = {}
    for c in cwe_list:
        for key in classify_cwe(c):
            scores[key] = max(scores.get(key, 0.0), PATTERNS[key].weight * 0.9)
    for key, sc in classify_text(text):
        scores[key] = max(scores.get(key, 0.0), sc)
    return sorted(scores.items(), key=lambda kv: (-kv[1], kv[0]))