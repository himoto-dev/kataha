"""What this engine has learned, in a form a check can read.

Lessons written as prose in a document are not knowledge a program can act on. The
same mistake was made eighteen times because each new detector started from nothing
and the lesson lived in a paragraph nobody re-read.

The file lives under kataha/knowledge/ rather than state/, because state/ is
gitignored and a lesson that is not in the repository is not remembered by the next
clone.

A lesson carries the misreading, what the bytes actually meant, the countermeasure,
and a guard: a test that fails if the countermeasure is removed. A lesson without a
guard is a wish, and this module reports it as such.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

import yaml

LESSONS_PATH = Path(__file__).with_name("lessons.yaml")


@dataclass(frozen=True)
class Lesson:
    id: str
    name: str
    read: str
    meant: str
    countermeasure: str
    guard: str
    recurrence: int
    absorbed: bool = True

    @property
    def guarded(self) -> bool:
        """A guard names a test, so it can be pointed at rather than believed."""
        return bool(self.guard.strip()) and ".py" in self.guard

    @property
    def settled(self) -> bool:
        """Whether a check now prevents the mistake.

        This is not derived from recurrence. The number of times a mistake was made
        is history and cannot be edited; whether a guard exists today is a fact about
        the present and is the only one worth asserting.
        """
        return self.absorbed and self.guarded


def load(path: Path | str = LESSONS_PATH) -> list[Lesson]:
    data = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
    out: list[Lesson] = []
    for raw in data.get("lessons") or []:
        out.append(
            Lesson(
                id=str(raw.get("id") or ""),
                name=str(raw.get("name") or ""),
                read=str(raw.get("read") or ""),
                meant=str(raw.get("meant") or ""),
                countermeasure=str(raw.get("countermeasure") or ""),
                guard=str(raw.get("guard") or ""),
                recurrence=int(raw.get("recurrence") or 0),
                absorbed=bool(raw.get("absorbed", True)),
            )
        )
    return out


def applicable(lessons: list[Lesson], text: str) -> list[Lesson]:
    """Lessons whose misreading mentions anything the new check is about to read.

    A detector is asked, before it runs, which recorded mistakes it is shaped like.
    Matching is on the words of the misreading, not on the detector's name, because
    the same mistake keeps arriving under a new name.
    """
    haystack = (text or "").lower()
    found = []
    for lesson in lessons:
        terms = [t for t in lesson.read.lower().replace(",", " ").split() if len(t) > 2]
        if any(term in haystack for term in terms):
            found.append(lesson)
    return found


def report(lessons: list[Lesson]) -> dict:
    unguarded = [l.id for l in lessons if not l.guarded]
    unsettled = [l.id for l in lessons if not l.settled]
    return {
        "lessons": len(lessons),
        "guarded": len(lessons) - len(unguarded),
        "unguarded": unguarded,
        "unsettled": unsettled,
        "recurrence_total": sum(l.recurrence for l in lessons),
    }
