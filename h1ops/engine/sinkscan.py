"""Language-aware sink scanner for no-auth-reachable RCE candidates.

The scanner does not claim to find vulnerabilities. It ranks places where an
attacker-controlled value could reach a dangerous sink, and it ranks them by how
close they sit to request handling, because a sink behind authentication is not
a no-auth RCE no matter how dangerous the call looks.
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path

# Sinks that turn data into code or commands.
SINKS = {
    "ruby": [
        (r"\beval\s*\(", "eval", 0.9),
        (r"\binstance_eval\b", "instance_eval", 0.7),
        (r"\bsend\s*\(", "send", 0.4),
        (r"\bpublic_send\s*\(", "public_send", 0.4),
        (r"YAML\.load\s*\(", "yaml-load", 0.9),
        (r"Marshal\.load\s*\(", "marshal-load", 0.9),
        (r"\bsystem\s*\(", "system", 0.8),
        (r"%x\{", "backtick", 0.8),
        (r"\bOpen3\.", "open3", 0.8),
        (r"\bKernel\.exec", "exec", 0.9),
        (r"ERB\.new\s*\(", "erb", 0.7),
        (r"\brender\s+inline:", "render-inline", 0.7),
        (r"\bconstantize\b", "constantize", 0.6),
        (r"\.html_safe\b", "html-safe", 0.3),
    ],
    "java": [
        (r"ObjectInputStream", "objectinputstream", 0.95),
        (r"readObject\s*\(", "readObject", 0.9),
        (r"XMLDecoder", "xmldecoder", 0.95),
        (r"XStream", "xstream", 0.8),
        (r"SnakeYAML|new Yaml\s*\(", "yaml", 0.8),
        (r"Runtime\.getRuntime\(\)\.exec", "runtime-exec", 0.95),
        (r"ProcessBuilder", "processbuilder", 0.9),
        (r"ScriptEngine.*eval|\.eval\s*\(", "script-eval", 0.8),
        (r"SpelExpressionParser|parseExpression", "spel", 0.85),
        (r"Ognl|ognl", "ognl", 0.85),
        (r"TemplateEngine|freemarker|velocity", "template", 0.6),
        (r"URLClassLoader", "urlclassloader", 0.8),
        (r"InitialContext\.lookup|\.lookup\s*\(", "jndi-lookup", 0.9),
        (r"getParameter\s*\(", "getParameter", 0.3),
    ],
    "python": [
        (r"\beval\s*\(", "eval", 0.9),
        (r"\bexec\s*\(", "exec", 0.9),
        (r"\bpickle\.loads?\s*\(", "pickle", 0.95),
        (r"\byaml\.load\s*\(", "yaml-load", 0.9),
        (r"\bmarshal\.loads?\s*\(", "marshal", 0.9),
        (r"\bsubprocess\.(?:call|run|Popen|check_output)", "subprocess", 0.8),
        (r"os\.(?:system|popen)", "os-system", 0.9),
        (r"\b__import__\s*\(", "dunder-import", 0.6),
        (r"render_template_string", "render-string", 0.85),
        (r"Template\s*\(.*\)\.render", "jinja-template", 0.8),
        (r"\.format\s*\(.*request", "format-inject", 0.5),
        (r"send_file|open\s*\(.*request", "file-read", 0.6),
    ],
    "go": [
        (r"os/exec", "os-exec", 0.8),
        (r"exec\.Command", "exec-command", 0.85),
        (r"template\.HTML\s*\(", "template-html", 0.7),
        (r"text/template", "text-template", 0.6),
        (r"\.Execute\s*\(", "template-execute", 0.5),
        (r"unsafe\.Pointer", "unsafe", 0.4),
        (r"plugin\.Open", "plugin-open", 0.8),
        (r"filepath\.Join\s*\(.*r\.", "path-join", 0.6),
        (r"os\.Open\s*\(|os\.Create\s*\(", "file-open", 0.5),
        (r"http\.HandleFunc|\.GET\s*\(|\.POST\s*\(", "route", 0.2),
    ],
}

EXT = {
    ".rb": "ruby", ".java": "java", ".kt": "java",
    ".py": "python", ".go": "go",
}

# Request-handling code: a sink near one of these is reachable without a login.
ROUTE_PATTERNS = {
    "ruby": [r"\bdef\s+\w+", r"routes\.draw", r"\bget\s+['\"]", r"\bpost\s+['\"]"],
    "java": [r"@(?:Get|Post|Put|Delete|Request)Mapping", r"@Path", r"doGet|doPost",
             r"HttpServlet"],
    "python": [r"@app\.(?:route|get|post)", r"@router\.(?:get|post)",
               r"def\s+\w+\(.*request", r"path\s*\("],
    "go": [r"http\.HandleFunc", r"\.GET\s*\(", r"\.POST\s*\(", r"c\.Param",
           r"r\.URL\.Query"],
}

# Files that prove the value is untrusted.
TAINT_HINTS = [r"request\.", r"params\[", r"req\.", r"r\.FormValue", r"r\.URL",
               r"getParameter", r"request\.args", r"request\.form",
               r"c\.Query", r"ctx\.", r"input\(", r"stdin"]


@dataclass
class Hit:
    path: str
    line: int
    lang: str
    sink: str
    weight: float
    code: str
    tainted: bool = False
    near_route: bool = False
    score: float = 0.0

    def as_dict(self) -> dict:
        return {"path": self.path, "line": self.line, "lang": self.lang,
                "sink": self.sink, "weight": self.weight, "code": self.code[:180],
                "tainted": self.tainted, "near_route": self.near_route,
                "score": round(self.score, 3)}


def _read(path: Path) -> list[str]:
    try:
        return path.read_text(encoding="utf-8", errors="replace").splitlines()
    except Exception:  # noqa: BLE001
        return []


def scan(root: Path, *, max_file_bytes: int = 800_000,
         context: int = 12) -> list[Hit]:
    hits: list[Hit] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames
                       if d not in {".git", "node_modules", "vendor", "target",
                                    "build", "dist", "__pycache__", ".venv"}]
        for fn in filenames:
            ext = os.path.splitext(fn)[1].lower()
            lang = EXT.get(ext)
            if not lang:
                continue
            p = Path(dirpath) / fn
            try:
                if p.stat().st_size > max_file_bytes:
                    continue
            except OSError:
                continue
            lines = _read(p)
            if not lines:
                continue
            rel = str(p.relative_to(root)).replace("\\", "/")
            for i, line in enumerate(lines, 1):
                stripped = line.strip()
                if stripped.startswith(("#", "//", "*", "/*")):
                    continue
                for pat, name, weight in SINKS[lang]:
                    if re.search(pat, line):
                        window = "\n".join(lines[max(0, i - context): i + context])
                        tainted = any(re.search(t, window) for t in TAINT_HINTS)
                        near = any(re.search(r, window) for r in ROUTE_PATTERNS[lang])
                        h = Hit(path=rel, line=i, lang=lang, sink=name,
                                weight=weight, code=stripped,
                                tainted=tainted, near_route=near)
                        # Reachability dominates: a tainted sink in a request
                        # handler is the only thing worth reading by hand.
                        h.score = weight * (1.0 + 0.8 * tainted + 0.7 * near)
                        hits.append(h)
    hits.sort(key=lambda h: -h.score)
    return hits


def report(hits: list[Hit], *, top: int = 40) -> str:
    out = []
    for h in hits[:top]:
        flags = []
        if h.tainted:
            flags.append("TAINT")
        if h.near_route:
            flags.append("ROUTE")
        out.append("%5.2f %-8s %-16s %-44s %s\n        %s" % (
            h.score, h.lang, h.sink, h.path[:44], ",".join(flags) or "-",
            h.code[:110]))
    return "\n".join(out)
