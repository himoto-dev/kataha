"""Electron surface counter - count before reading.

LIMITATION, measured against tests/fixtures/electron-fixture: this matches text,
not code, so a comment or string literal that names a guard is counted as one.
The fixture contains the comment 'no will-redirect handler anywhere' and the
counter reported three navigation guards where the code has two. Every site must
be confirmed by reading the line. The count is a starting point for the read, not
a finding."""
import json, re, sys
from pathlib import Path

Q = chr(34) + chr(39) + chr(96)
RULES = [
    ("webPreferences blocks", re.compile(r"webPreferences\s*:\s*\{")),
    ("security prefs", re.compile(r"\b(nodeIntegration|contextIsolation|sandbox|webSecurity)\s*:\s*([A-Za-z0-9_.]+)")),
    ("ipcMain channels", re.compile(r"ipcMain\.(handle|on|handleOnce|once)\s*\(\s*[\"\x27\x60]([^\"\x27\x60]+)")),
    ("contextBridge", re.compile(r"contextBridge\.exposeInMainWorld\s*\(\s*[\"\x27\x60]([^\"\x27\x60]+)")),
    ("navigation guards", re.compile(r"(will-navigate|will-redirect|setWindowOpenHandler|will-attach-webview)")),
    ("shell.openExternal", re.compile(r"shell\.openExternal\s*\(")),
]

def js_files(root):
    for pat in ("*.js", "*.mjs", "*.cjs"):
        for p in root.rglob(pat):
            if "node_modules" not in p.parts:
                yield p

def main(argv):
    if len(argv) != 2:
        print("usage: electron_surface.py <dir>", file=sys.stderr)
        return 2
    root = Path(argv[1])
    if not root.is_dir():
        print("not a directory", file=sys.stderr)
        return 2
    hits = {name: [] for name, _ in RULES}
    for p in js_files(root):
        text = p.read_text(encoding="utf-8", errors="replace")
        for name, rx in RULES:
            for m in rx.finditer(text):
                line = text[:m.start()].count(chr(10)) + 1
                hits[name].append([str(p), line, m.group(0)[:140]])
    for name, _ in RULES:
        print("== %s: %d" % (name, len(hits[name])))
        for path, line, txt in hits[name][:12]:
            print("   %s:%d  %s" % (path, line, txt))
        if len(hits[name]) > 12:
            print("   ... %d more" % (len(hits[name]) - 12))
    (root.parent / "surface.json").write_text(json.dumps(hits, indent=1), encoding="utf-8")
    return 0

if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
