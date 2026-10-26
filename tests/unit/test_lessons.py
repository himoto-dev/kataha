"""The lesson list is part of the test suite, not a document beside it.

Two failures are worth having. An unguarded lesson means the countermeasure is a
sentence rather than a check, so removing the check would cost nothing and the
mistake would return. An unsettled lesson means it has been made more than three
times, which is evidence the process is not absorbing it.

This file fails today on purpose: `substring-as-fact` has no guard yet. A suite that
goes green while a known-unfixed mistake sits in the list is worse than a red one.
"""

from __future__ import annotations

import pytest

from kataha.knowledge.lessons import applicable, load, report


LESSONS = load()


def test_the_file_parses_and_is_not_empty():
    assert len(LESSONS) >= 10
    assert all(l.id and l.name for l in LESSONS)


def test_every_lesson_names_what_it_misread():
    for lesson in LESSONS:
        assert lesson.read.strip(), lesson.id
        assert lesson.meant.strip(), lesson.id
        assert lesson.countermeasure.strip(), lesson.id


def test_no_lesson_is_unguarded():
    unguarded = [l.id for l in LESSONS if not l.guarded]
    assert unguarded == [], (
        "a lesson without a guard is a wish: " + ", ".join(unguarded)
    )


def test_no_lesson_is_unabsorbed():
    """recurrence is history and cannot be edited; absorption is the present and can.

    Asserting on the count would make this test permanently red, which teaches a
    reader to ignore it. Asserting on whether a guard exists today is a claim that
    can be made true.
    """
    unabsorbed = [l.id for l in LESSONS if not l.settled]
    assert unabsorbed == [], (
        "no guard prevents these mistakes: " + ", ".join(unabsorbed)
    )


def test_recurrence_is_recorded_honestly():
    """A lesson made many times must say so, even after it is fixed."""
    assert all(l.recurrence >= 1 for l in LESSONS)
    assert max(l.recurrence for l in LESSONS) >= 4


def test_the_report_separates_the_three_numbers():
    data = report(LESSONS)
    assert data["lessons"] == len(LESSONS)
    assert data["guarded"] + len(data["unguarded"]) == len(LESSONS)


def test_a_detector_is_told_which_mistakes_it_resembles():
    """Asking before running is the point of the file."""
    found = applicable(LESSONS, "we will read status 200 and call it a route")
    assert any(l.id == "catch-all-200" for l in found)


def test_an_unrelated_check_matches_nothing():
    assert applicable(LESSONS, "zzz qqq") == []
