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
    # True when the scan was restricted to the files the fix touched. The share
    # heuristic below exists because a needle matching half of a whole package is
    # a common word; when the search is one file wide, one match is the signal.
    path_filtered: bool = False
    # How many members matched the path filter. Zero in the new release means the
    # changed module is not in this artifact at all -- it may have moved to a shared
    # library or the sources jar may not ship it -- so absence of the needle proves
    # nothing and the verdict has to be "unknown", not "missing".
    path_hits: int = 0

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
        if not self.files_scanned or self.path_filtered:
            return False
        return (self.files_matching / self.files_scanned) > self.GENERIC_SHARE

    @property
    def verdict(self) -> str:
        if self.error:
            return "unknown"
        if self.path_filtered and self.path_hits == 0:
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


def changed_paths(patch: str) -> list[str]:
    """Paths the diff touches, from the +++ headers.

    Searching a whole package for a signature is imprecise: tokio 1.54.0 already
    contains "handle: scheduler::Handle" twice elsewhere. The diff names the file
    the change landed in, and looking only there turns a weak signal into a strong
    one.
    """
    out: list[str] = []
    for line in (patch or "").splitlines():
        if not line.startswith("+++ "):
            continue
        path = line[4:].strip()
        if path.startswith("b/"):
            path = path[2:]
        if path in ("/dev/null", ""):
            continue
        if path not in out:
            out.append(path)
    return out


def removed_snippets(patch: str, limit: int = 6, min_len: int = 18) -> list[str]:
    """Lines the patch deleted, long enough to be fingerprints.

    A fix is not always an addition. Replacing a custom TrustManager with a library
    call deletes the vulnerable code and adds nothing recognisable, so searching for
    added lines reports "the fix is missing" when the release simply no longer has
    the code. The mirror check looks for the removed lines instead: present before,
    gone after, means the change landed.
    """
    candidates: list[str] = []
    for line in (patch or "").splitlines():
        if not line.startswith("-") or line.startswith("---"):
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


def is_removal_style(patch: str) -> bool:
    """True when the patch deletes more than it adds."""
    added = sum(1 for line in (patch or "").splitlines()
                if line.startswith("+") and not line.startswith("+++"))
    removed = sum(1 for line in (patch or "").splitlines()
                  if line.startswith("-") and not line.startswith("---"))
    return removed > added


def path_suffixes(paths: list[str], keep: int = 3) -> list[str]:
    """Progressively shorter tails of each path.

    A workspace member is published without its workspace prefix: the repository
    path tokio/src/runtime/time/entry.rs appears in the crate as
    tokio-1.54.1/src/runtime/time/entry.rs. Matching on the tail survives that
    rewrite, which exact-path matching does not.
    """
    out: list[str] = []
    for raw in paths or []:
        parts = [p for p in str(raw).replace("\\", "/").split("/") if p]
        for start in range(0, max(1, len(parts) - keep + 1)):
            tail = "/".join(parts[start:])
            if tail and tail not in out:
                out.append(tail)
    return out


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


# Ecosystems whose archive URL is derivable from the coordinates alone: no registry
# metadata round trip, just the file.
_DIRECT = {
    "crates": "https://crates.io/api/v1/crates/{package}/{version}/download",
    "cargo": "https://crates.io/api/v1/crates/{package}/{version}/download",
    "go": "https://proxy.golang.org/{package}/@v/{version}.zip",
}


def _direct_url(ecosystem: str, package: str, version: str) -> str | None:
    eco = (ecosystem or "").lower()
    if eco in _DIRECT:
        return _DIRECT[eco].format(
            package=urllib.parse.quote(package, safe="/"),
            version=version,
        )
    if eco == "maven":
        group, _, artifact = package.partition(":")
        if not artifact:
            raise AdapterError("maven needs group:artifact, got " + repr(package))
        base = "https://repo1.maven.org/maven2/" + group.replace(".", "/") + "/" + artifact
        # The sources jar carries the code a symbol search needs; the binary jar
        # would match minified class names instead of the source.
        return base + "/" + version + "/" + artifact + "-" + version + "-sources.jar"
    if eco == "nuget":
        lowered = package.lower()
        upper = version
        return (
            "https://api.nuget.org/v3-flatcontainer/" + lowered + "/" + upper.lower()
            + "/" + lowered + "." + upper.lower() + ".nupkg"
        )
    return None


def _registry_url(ecosystem: str, package: str, version: str) -> str:
    eco = (ecosystem or "").lower()
    if eco in ("npm", "node", "javascript"):
        return "https://registry.npmjs.org/" + urllib.parse.quote(package, safe="@") + "/" + version
    if eco in ("pip", "pypi", "python"):
        return "https://pypi.org/pypi/" + urllib.parse.quote(package) + "/" + version + "/json"
    raise AdapterError("unsupported ecosystem " + repr(ecosystem))


def tarball_url(ecosystem: str, package: str, version: str, timeout: float = 30.0) -> str:
    direct = _direct_url(ecosystem, package, version)
    if direct:
        return direct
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


def download(url: str, dest: Path, timeout: float = 120.0, max_bytes: int | None = None) -> Path:
    """Fetch an archive, refusing to store more than max_bytes.

    The first version downloaded the whole file and only then rejected it for being
    too large, which spent 45 MB per skipped Pillow release. Reading in chunks and
    stopping at the cap makes a skipped package cost one chunk instead.
    """
    if dest.exists() and dest.stat().st_size > 0:
        return dest
    dest.parent.mkdir(parents=True, exist_ok=True)
    limit = max_bytes if max_bytes is not None else MAX_ARCHIVE_BYTES
    req = urllib.request.Request(url, headers={"User-Agent": UA}, method="GET")
    written = 0
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp, open(dest, "wb") as fh:
            while True:
                chunk = resp.read(1 << 16)
                if not chunk:
                    break
                written += len(chunk)
                if written > limit:
                    fh.close()
                    dest.unlink(missing_ok=True)
                    raise AdapterError(
                        "archive exceeds the " + str(limit // 1_000_000) + " MB cap; "
                        "abandoned after " + str(written // 1_000_000) + " MB"
                    )
                fh.write(chunk)
    except AdapterError:
        raise
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        dest.unlink(missing_ok=True)
        raise AdapterError("download failed: " + str(exc)) from None
    return dest


def _sniff(path: Path) -> str:
    """Decide the container from its bytes, not from the name we gave it.

    The download names a file after what we expect, and that expectation is
    sometimes wrong: a NuGet .nupkg is a zip, and a RubyGems .gem is a tar with a
    data.tar.gz inside it. Trusting the name made every one of those comparisons
    fail as "archive unreadable", which is why rubygems and nuget produced no
    landed verdicts at all.
    """
    with open(path, "rb") as fh:
        head = fh.read(4)
    if head[:2] == bytes([0x1F, 0x8B]):
        return "tgz"
    if head[:2] == bytes([0x1F, 0x8B]):
        return "zip"
    return "tar"


def _iter_members(path: Path, with_names: bool = False):
    kind = _sniff(path)
    if kind in ("tgz", "tar"):
        mode = "r:gz" if kind == "tgz" else "r:"
        with tarfile.open(path, mode) as tf:
            for member in tf:
                if not member.isfile() or member.size > MAX_MEMBER_BYTES:
                    continue
                fh = tf.extractfile(member)
                if fh is None:
                    continue
                payload = fh.read()
                # A .gem is a tar whose only real content is data.tar.gz.
                if member.name.endswith((".tar.gz", ".tgz")) and payload[:2] == bytes([0x1F, 0x8B]):
                    for inner_name, inner in _iter_nested(payload):
                        yield (member.name + "!" + inner_name, inner) if with_names else inner
                    continue
                yield (member.name, payload) if with_names else payload
        return
    if kind == "zip":
        with zipfile.ZipFile(path) as zf:
            for info in zf.infolist():
                if info.file_size > MAX_MEMBER_BYTES:
                    continue
                payload = zf.read(info)
                yield (info.filename, payload) if with_names else payload
        return
    raise AdapterError("unrecognised archive: " + str(path))


def _iter_nested(blob: bytes):
    import io as _io

    with tarfile.open(fileobj=_io.BytesIO(blob), mode="r:gz") as tf:
        for member in tf:
            if not member.isfile() or member.size > MAX_MEMBER_BYTES:
                continue
            fh = tf.extractfile(member)
            if fh is not None:
                yield member.name, fh.read()


def search_archive(path: Path, needles: list[str], paths: list[str] | None = None) -> tuple[int, int, list[str]]:
    scanned = 0
    matching = 0
    seen: list[str] = []
    path_hits = 0
    wanted = [p for p in (paths or []) if p]
    for name, data in _iter_members(path, with_names=True):
        if scanned >= MAX_MEMBERS:
            break
        if wanted and not any(name.replace("\\", "/").endswith(p) for p in wanted):
            continue
        scanned += 1
        if wanted:
            path_hits += 1
        hit = False
        for needle in needles:
            if needle.encode() in data:
                hit = True
                if needle not in seen:
                    seen.append(needle)
        if hit:
            matching += 1
    return scanned, matching, seen, path_hits


def check_package(ecosystem: str, package: str, version: str, needles: list[str], workdir: Path,
                  paths: list[str] | None = None) -> ArtifactCheck:
    """Fetch one published release and look for the identifiers the fix added."""
    result = ArtifactCheck(package=package, version=version, ecosystem=ecosystem, needles=list(needles))
    if not needles:
        result.error = "no distinctive identifiers were extracted from the fix"
        return result
    try:
        url = tarball_url(ecosystem, package, version)
        suffix = ".zip" if url.endswith(".zip") else (".jar" if url.endswith(".jar") else ".tgz")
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
        scanned, matching, seen, path_hits = search_archive(dest, needles, paths)
    except AdapterError as exc:
        result.error = str(exc)
        return result
    except (tarfile.TarError, zipfile.BadZipFile, OSError) as exc:
        result.error = "archive unreadable: " + str(exc)
        return result
    result.files_scanned = scanned
    result.files_matching = matching
    result.matched = seen
    result.path_filtered = bool(paths)
    result.path_hits = path_hits
    return result
