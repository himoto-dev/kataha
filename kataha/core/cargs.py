"""Split C call arguments by parenthesis depth, not by commas.

Written because a regex that split on the last comma read 25 of 69 user-copy sites and
said nothing about the other 44. A scan whose denominator is wrong reports safety it did
not measure.

This does one thing: given a call's argument text, return the top-level arguments.
"""

from __future__ import annotations

from dataclasses import dataclass

OPEN = {"(": ")", "[": "]", "{": "}"}
CLOSE = set(OPEN.values())

class Unbalanced(ValueError):
    """The text does not close. Never silently repaired."""

def split_args(text: str) -> list[str]:
    """Split on commas that sit at depth zero.

    Quoted strings and character literals are skipped so a comma inside one does
    not split the argument list.
    """
    args: list[str] = []
    depth = 0
    current: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch in ('"', "'"):
            quote = ch
            current.append(ch)
            i += 1
            while i < n:
                current.append(text[i])
                if text[i] == "\\" and i + 1 < n:
                    current.append(text[i + 1])
                    i += 2
                    continue
                if text[i] == quote:
                    i += 1
                    break
                i += 1
            continue
        if ch in OPEN:
            depth += 1
            current.append(ch)
        elif ch in CLOSE:
            depth -= 1
            if depth < 0:
                raise Unbalanced(f"closing {ch!r} without an opener")
            current.append(ch)
        elif ch == "," and depth == 0:
            args.append("".join(current).strip())
            current = []
        else:
            current.append(ch)
        i += 1
    if depth != 0:
        raise Unbalanced(f"{depth} unclosed bracket(s)")
    tail = "".join(current).strip()
    if tail or args:
        args.append(tail)
    return args

@dataclass(frozen=True)
class Call:
    """A call site: its name, its arguments, and where it starts."""

    name: str
    args: tuple[str, ...]
    offset: int
    line: int

    def arg(self, index: int) -> str:
        return self.args[index] if -len(self.args) <= index < len(self.args) else ""

def find_calls(text: str, names: tuple[str, ...]) -> list[Call]:
    """Every call to one of `names`, with arguments split at depth zero.

    Nested calls are included: `memcpy(a, b, size_mul(n, 4))` yields the outer
    call with three arguments, the third of which contains a call. That is what
    the last-comma split got wrong.
    """
    out: list[Call] = []
    for name in names:
        start = 0
        while True:
            at = text.find(name, start)
            if at == -1:
                break
            start = at + len(name)
            after = at + len(name)
            # Must be a call, not a mention: next non-space must be '(' and the
            # character before must not be an identifier character.
            while after < len(text) and text[after] in " \t\n\r":
                after += 1
            if after >= len(text) or text[after] != "(":
                continue
            if at > 0 and (text[at - 1].isalnum() or text[at - 1] == "_"):
                continue
            depth = 0
            i = after
            while i < len(text):
                if text[i] == "(":
                    depth += 1
                elif text[i] == ")":
                    depth -= 1
                    if depth == 0:
                        break
                i += 1
            if depth != 0:
                continue
            try:
                args = tuple(split_args(text[after + 1:i]))
            except Unbalanced:
                continue
            out.append(Call(name=name, args=args, offset=at,
                            line=text[:at].count(chr(10)) + 1))
    out.sort(key=lambda c: c.offset)
    return out
