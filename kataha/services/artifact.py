"""Verify a "first patched version" claim against the published package.

The repository is not what users install. A tag can be correct while the tarball is
not, and a tarball is what npm install or pip install delivers. Checking the artifact
is therefore the strongest available statement about whether a release is patched,
and it needs no checkout -- only the registry.

The check is: take the identifiers the fix commit introduced, and ask whether the
published package for the claimed version contains any of them. If none appears, the
release does not carry that change.
"""

from __future__ import annotations

import json
import re
import tarfile
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from dataclasses import dataclass, field
from pathlib import Path

from kataha.core.errors import AdapterError

UA = "kataha/0.1 (+advisory verification)"
MAX_MEMBER_BYTES = 3_000_000
# A sweep of 75 advisories twice each pulled 175 MB before the first verdict
# because next.js and Pillow ship enormous tarballs. Above this size the
# comparison is skipped and reported as unknown rather than silently slow.
MAX_ARCHIVE_BYTES = 25_000_000
# Members scanned per archive; a bundle with thousands of files rarely needs
# all of them to answer one question.
MAX_MEMBERS = 400

_IDENT = re.compile(r"\b([A-Za-z_$][\w$]{5,})\b")
_STOP = {
    "function", "return", "const", "import", "export", "default", "typeof",
    "instanceof", "undefined", "prototype", "constructor", "arguments", "require",
    "module", "exports", "async", "await", "class", "extends", "string", "number",
    "boolean", "object", "length", "options", "component", "includes", "replace",
    "split", "slice", "values", "filter", "concat", "toString", "hasOwn",
}


@dataclass
class ArtifactCheck:
    package: str
    version: str
    ecosystem: str
    needles: list[str] = field(default_factory=list)
    files_scanned: int = 0
    files_matching: int = 0
    matched: list[str] = field(default_factory=list)
    error: str = ""

    # A needle that turns up in most of the archive is a word the language uses
    # everywhere, not a signature of the fix. setuptools@84.1.0 matched 258 of 519
    # files on the first version of this check, which meant the check could only
    # ever say "patched" and therefore said nothing.
    GENERIC_SHARE = 0.2

    @property
    def contains_fix(self) -> bool:
        return self.files_matching > 0

    @property
    def inconclusive(self) -> bool:
        if not self.files_scanned:
            return False
        return (self.files_matching / self.files_scanned) > self.GENERIC_SHARE

    @property
    def verdict(self) -> str:
        if self.error:
            return "unknown"
        if self.inconclusive:
            return "inconclusive"
        return "contains_fix" if self.contains_fix else "lacks_fix"


def added_identifiers(patch: str, limit: int = 12) -> list[str]:
    """Identifiers introduced on added lines of a unified diff.

    Only added lines, and only names that do not also appear on a removed line: a
    rename keeps both spellings in the diff and neither is distinctive.
    """
    added: list[str] = []
    removed: list[str] = []
    for line in (patch or "").splitlines():
        if line.startswith("+") and not line.startswith("+++"):
            for m in _IDENT.finditer(line[1:]):
                name = m.group(1)
                if name.lower() in _STOP:
                    continue
                if name not in added:
                    added.append(name)
        elif line.startswith("-") and not line.startswith("---"):
            removed.append(line[1:])
    removed_blob = "\n".join(removed)
    return [n for n in added if n not in removed_blob][:limit]


_NOISE_LINE = re.compile(r"^(?:|[{}\[\]();,]+|[A-Za-z_$][\w$]*:\s*[{}]\s*,?)$")


def added_snippets(patch: str, limit: int = 6, min_len: int = 18) -> list[str]:
    """Added lines long enough to be fingerprints.

    An identifier can be a word the codebase already uses; a whole added line is
    much harder to match by accident. Longest first, and lines consisting only of
    punctuation or a bare object key are dropped because they carry no signal.
    """
    candidates: list[str] = []
    for line in (patch or "").splitlines():
        if not line.startswith("+") or line.startswith("+++"):
            continue
        body = line[1:].strip()
        if len(body) < min_len:
            continue
        if body.startswith(("//", "*", "/*", "#", "<!--")):
            continue
        if _NOISE_LINE.match(body):
            continue
        candidates.append(body)
    seen: list[str] = []
    for body in sorted(candidates, key=len, reverse=True):
        if body not in seen:
            seen.append(body)
    return seen[:limit]


def _registry_url(ecosystem: str, package: str, version: str) -> str:
    eco = (ecosystem or "").lower()
    if eco in ("npm", "node", "javascript"):
        return "https://registry.npmjs.org/" + urllib.parse.quote(package, safe="@") + "/" + version
    if eco in ("pip", "pypi", "python"):
        return "https://pypi.org/pypi/" + urllib.parse.quote(package) + "/" + version + "/json"
    raise AdapterError("unsupported ecosystem " + repr(ecosystem))


def tarball_url(ecosystem: str, package: str, version: str, timeout: float = 30.0) -> str:
    url = _registry_url(ecosystem, package, version)
    req = urllib.request.Request(url, headers={"User-Agent": UA}, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            payload = json.loads(resp.read().decode("utf-8", "replace"))
    except urllib.error.HTTPError as exc:
        raise AdapterError(url + " returned " + str(exc.code)) from None
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise AdapterError(url + " unreachable: " + str(exc)) from None
    except json.JSONDecodeError:
        raise AdapterError(url + " did not return JSON") from None

    if (ecosystem or "").lower() in ("npm", "node", "javascript"):
        dist = (payload.get("dist") or {}).get("tarball")
        if not dist:
            raise AdapterError("npm returned no tarball for " + package + "@" + version)
        return dist
    urls = payload.get("urls") or []
    for entry in urls:
        if (entry.get("packagetype") or "") == "sdist":
            return entry["url"]
    if urls:
        return urls[0]["url"]
    raise AdapterError("pypi returned no files for " + package + "@" + version)


def download(url: str, dest: Path, timeout: float = 120.0) -> Path:
    if dest.exists() and dest.stat().st_size > 0:
        return dest
    dest.parent.mkdir(parents=True, exist_ok=True)
    req = urllib.request.Request(url, headers={"User-Agent": UA}, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp, open(dest, "wb") as fh:
            fh.write(resp.read())
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise AdapterError("download failed: " + str(exc)) from None
    return dest


def _iter_members(path: Path):
    name = str(path).lower()
    if name.endswith((".tgz", ".tar.gz")):
        with tarfile.open(path, "r:gz") as tf:
            for member in tf:
                if not member.isfile() or member.size > MAX_MEMBER_BYTES:
                    continue
                fh = tf.extractfile(member)
                if fh is not None:
                    yield fh.read()
        return
    if name.endswith(".zip"):
        with zipfile.ZipFile(path) as zf:
            for info in zf.infolist():
                if info.file_size > MAX_MEMBER_BYTES:
                    continue
                yield zf.read(info)
        return
    raise AdapterError("unrecognised archive type: " + str(path))


def search_archive(path: Path, needles: list[str]) -> tuple[int, int, list[str]]:
    scanned = 0
    matching = 0
    seen: list[str] = []
    for data in _iter_members(path):
        if scanned >= MAX_MEMBERS:
            break
        scanned += 1
        hit = False
        for needle in needles:
            if needle.encode() in data:
                hit = True
                if needle not in seen:
                    seen.append(needle)
        if hit:
            matching += 1
    return scanned, matching, seen


def check_package(ecosystem: str, package: str, version: str, needles: list[str], workdir: Path) -> ArtifactCheck:
    """Fetch one published release and look for the identifiers the fix added."""
    result = ArtifactCheck(package=package, version=version, ecosystem=ecosystem, needles=list(needles))
    if not needles:
        result.error = "no distinctive identifiers were extracted from the fix"
        return result
    try:
        url = tarball_url(ecosystem, package, version)
        suffix = ".zip" if url.endswith(".zip") else ".tgz"
        dest = workdir / (package.replace("/", "__").replace("@", "") + "-" + version + suffix)
        if dest.exists() and dest.stat().st_size > MAX_ARCHIVE_BYTES:
            result.error = (
                "archive is " + str(dest.stat().st_size // 1_000_000) + " MB, above the "
                + str(MAX_ARCHIVE_BYTES // 1_000_000) + " MB cap; comparison skipped"
            )
            return result
        download(url, dest)
        if dest.stat().st_size > MAX_ARCHIVE_BYTES:
            result.error = (
                "archive is " + str(dest.stat().st_size // 1_000_000) + " MB, above the "
                + str(MAX_ARCHIVE_BYTES // 1_000_000) + " MB cap; comparison skipped"
            )
            return result
        scanned, matching, seen = search_archive(dest, needles)
    except AdapterError as exc:
        result.error = str(exc)
        return result
    except (tarfile.TarError, zipfile.BadZipFile, OSError) as exc:
        result.error = "archive unreadable: " + str(exc)
        return result
    result.files_scanned = scanned
    result.files_matching = matching
    result.matched = seen
    return result
