"""Added-line fingerprints: longer needles that are harder to match by accident."""

from __future__ import annotations

from kataha.services.artifact import added_snippets


def test_a_long_added_line_is_a_snippet():
    patch = "+  const decoded = decodeRoutePath(rawPath, options)\n"
    got = added_snippets(patch)
    assert got and "decodeRoutePath" in got[0]


def test_short_lines_are_not_snippets():
    assert added_snippets("+  return x\n") == []


def test_comment_lines_are_not_snippets():
    patch = "+  // this comment is long enough to pass the length filter\n"
    assert added_snippets(patch) == []


def test_brace_and_key_only_lines_are_not_snippets():
    patch = "+  }),\n+  options: {},\n"
    assert added_snippets(patch) == []


def test_the_longest_line_comes_first():
    patch = (
        "+  const a = helperOne(argumentOne)\n"
        "+  const b = helperTwo(argumentTwo, someLongerArgumentName)\n"
    )
    got = added_snippets(patch)
    assert len(got[0]) >= len(got[1])


def test_the_limit_is_respected():
    patch = "".join(f"+  const value{i} = computeSomethingInteresting({i})\n" for i in range(10))
    assert len(added_snippets(patch, limit=3)) == 3


def test_removed_lines_contribute_nothing():
    assert added_snippets("-  const removed = computeSomethingInteresting(1)\n") == []


def test_duplicates_collapse():
    line = "+  const decoded = decodeRoutePath(rawPath, options)\n"
    assert len(added_snippets(line + line)) == 1
