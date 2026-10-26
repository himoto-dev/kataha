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
        # ---- added after a corpus census of 3,418 advisories -------------------
        # These carry observable and traversal like the rest, but their provenance
        # differs: they were earned from the census, not from a defect this project
        # verified itself. The distinction is recorded so a later reader does not
        # mistake frequency in a corpus for evidence of having found one.
        Pattern(
            key="markup_injection",
            name="Data placed into a markup context without the context encoding it",
            observable=(
                "A value that reaches HTML, an attribute, a URL or a script body "
                "without the encoding that context requires: HTML-escaped into a "
                "script, URL-encoded into an attribute, or escaped once and "
                "inserted twice."
            ),
            traversal=(
                "For each sink, name the context it writes into, then find the "
                "encoder applied on the path that reaches it. A sink reached by two "
                "paths with different encoders is the same defect as a missing check "
                "on a sibling path."
            ),
            cwes=("CWE-79", "CWE-80", "CWE-116", "CWE-74"),
            prose=(
                r"cross[- ]site scripting|\bxss\b",
                r"html injection|markup injection|script injection",
                r"unescaped|not escaped|without (?:html )?escaping",
                r"sanitiz(?:ed|ation) (?:is )?(?:missing|incomplete|bypass)",
            ),
            weight=1.3,
        ),
        Pattern(
            key="path_escape",
            name="A path is checked before it is resolved",
            observable=(
                "A path built from user input is compared against a prefix or a "
                "blocklist before it is canonicalised, so a traversal, an encoded "
                "separator, or a symlink resolves to somewhere the check never saw."
            ),
            traversal=(
                "Find the order of canonicalise and compare on every entry point. "
                "Then take each sibling that accepts a name -- archive member, "
                "template, module, static file -- and check whether it does either."
            ),
            cwes=("CWE-22", "CWE-23", "CWE-36", "CWE-59", "CWE-29", "CWE-61"),
            prose=(
                r"path traversal|directory traversal",
                r"outside (?:of )?(?:the )?(?:root|base|document|web)",
                r"symlink|symbolic link",
                r"(?:not|without) (?:canonical|normalis|normaliz)",
            ),
            weight=1.3,
        ),
        Pattern(
            key="object_substitution",
            name="A serialised payload chooses the type that is instantiated",
            observable=(
                "Deserialisation, a polymorphic binding, or a template expression "
                "lets the payload name the class or the expression that runs, so the "
                "allowlist is bypassed by choosing a permitted type with a dangerous "
                "constructor or by reaching a gadget the check did not consider."
            ),
            traversal=(
                "Enumerate every type the deserialiser can instantiate and every "
                "constructor that runs during construction, then check which of them "
                "are reachable from a permitted entry."
            ),
            cwes=("CWE-502", "CWE-94", "CWE-470", "CWE-915", "CWE-1321"),
            prose=(
                r"deseriali[sz]|unmarshal|pickle|readObject|fromXML|XStream",
                r"arbitrary (?:code|class|type) (?:execution|instantiation)",
                r"(?:allow|deny|block) ?list (?:bypass|circumvent)",
                r"prototype pollution",
            ),
            weight=1.4,
        ),
        Pattern(
            key="identity_assumed",
            name="Identity is taken from the request rather than established by it",
            observable=(
                "A value the client supplies decides who it is: a header, a cookie, "
                "a token claim, a path segment, or a field in the body. The check "
                "exists but validates the shape of the claim, not its origin."
            ),
            traversal=(
                "For every authorisation decision, name the value it trusts and the "
                "route by which that value arrived. Then ask what else can write it."
            ),
            cwes=("CWE-287", "CWE-306", "CWE-284", "CWE-269", "CWE-639", "CWE-807"),
            prose=(
                r"authentication bypass|auth(?:entication)? bypass",
                r"without (?:authentication|authorisation|authorization)",
                r"trusts? (?:the )?(?:client|request|header|cookie|claim)",
                r"spoof|impersonat|forge",
            ),
            weight=1.3,
        ),
        Pattern(
            key="server_fetches_url",
            name="The server fetches an address the caller chose",
            observable=(
                "A URL, host, or address from the request is fetched, resolved, or "
                "connected to without a check that survives resolution: a blocklist "
                "on the literal string, a redirect that leaves it, or a DNS answer "
                "that changes between check and connect."
            ),
            traversal=(
                "For each outbound fetch, check where the decision is made relative "
                "to the resolution, and whether redirects and alternate schemes are "
                "re-checked."
            ),
            cwes=("CWE-918", "CWE-441", "CWE-610"),
            prose=(
                r"server[- ]side request forgery|\bssrf\b",
                r"fetch(?:es)? (?:an? )?(?:arbitrary|user[- ]supplied|attacker)",
                r"internal (?:network|service|metadata|endpoint) (?:reach|access)",
                r"169\.254\.169\.254",
            ),
            weight=1.4,
        ),
        Pattern(
            key="interpreter_receives_data",
            name="Data reaches an interpreter that will parse it as code",
            observable=(
                "A value is concatenated into a query, a shell string, a template, "
                "or a regular expression, so the interpreter parses it as syntax. "
                "Escaping the wrong dialect, or escaping once for two layers, leaves "
                "it parseable."
            ),
            traversal=(
                "For each interpreter, find every concatenation into it and name the "
                "quoting dialect applied. Two layers means two encoders, applied in "
                "the order the data travels."
            ),
            cwes=("CWE-89", "CWE-78", "CWE-77", "CWE-94", "CWE-1336", "CWE-943"),
            prose=(
                r"sql injection|command injection|injection vulnerability",
                r"(?:os|shell) command",
                r"template injection|ssti|expression language",
                r"unsanitised|unsanitized|not (?:escaped|quoted|parameteris)",
            ),
            weight=1.4,
        ),
        Pattern(
            key="cross_site_authority",
            name="The browser is asked to act on authority it should not carry",
            observable=(
                "A state change that a cross-site request can trigger, or a redirect "
                "that leaves the origin while carrying the origin trust. The "
                "defence is on the credential, not on the action."
            ),
            traversal=(
                "For every state-changing route, check what proves the request came "
                "from the site, and for every redirect, check what restricts the "
                "target to the site."
            ),
            cwes=("CWE-352", "CWE-601", "CWE-346"),
            prose=(
                r"cross[- ]site request forgery|\bcsrf\b",
                r"open redirect|unvalidated redirect",
                r"no (?:csrf|anti[- ]forgery) token|missing csrf",
            ),
            weight=1.2,
        ),
        Pattern(
            key="timing_window",
            name="A check and the action it guards are separated in time",
            observable=(
                "A resource is validated, then used later, and something can change "
                "between the two: a path, a permission, a file, a balance. The "
                "second use reads the name, not the validated object."
            ),
            traversal=(
                "For each validate-then-use pair, ask whether the second step takes "
                "the object or re-resolves the name, and whether the window is "
                "observable to another actor."
            ),
            cwes=("CWE-362", "CWE-367", "CWE-364"),
            prose=(
                r"race condition|time[- ]of[- ]check|toctou",
                r"concurren|simultaneous|in parallel",
                r"between the (?:check|validation) and the (?:use|write)",
            ),
            weight=1.2,
        ),
        Pattern(
            key="work_factor_absent",
            name="Input size decides how much work is done",
            observable=(
                "A parse, a match, or a sort whose cost grows faster than the input, "
                "reached by a caller who chooses the input. The bound exists for "
                "normal use and not for adversarial use."
            ),
            traversal=(
                "For each parser and each regular expression, find the input the "
                "caller controls and ask what happens at the size the caller is "
                "allowed to send."
            ),
            cwes=("CWE-1333", "CWE-407", "CWE-400", "CWE-1050"),
            prose=(
                r"regular expression denial|redos|catastrophic backtracking",
                r"algorithmic complexity|quadratic|exponential",
                r"crafted (?:input|request|payload) (?:caus|lead)",
            ),
            weight=1.1,
        ),    ]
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