"""A faithful reimplementation of kDrive's CSV listing parser, for differential testing.

Source: Infomaniak/desktop-kDrive, src/libsyncengine/jobs/network/kDrive_API/listing/
        remotesnapshotitemhandler.cpp, read in full in phase 4 rounds 12-14.

The point is not to replace the C++ parser. The point is to have a second reading of the
same state machine that can be driven with hostile input in a fraction of a second, so that
a disagreement between the two is worth investigating.

Column order, from the header's CsvIndex enum:
    id, parent_id, name, type, size, created_at, last_modified_at, can_write, is_link
"""

from __future__ import annotations

from dataclasses import dataclass, field

EOF_DELIMITER = "#EOF"
N_COLUMNS = 9
IDX_NAME = 2


@dataclass
class ParsingState:
    index: int = 0
    reading_quoted: bool = False
    prev_char_quotes: bool = False
    read_next_line: bool = True
    tmp: str = ""
    double_quote_count: int = 0


@dataclass
class Item:
    fields: dict = field(default_factory=dict)
    name: str = ""

    def id(self):
        return self.fields.get(0, "")


class Result:
    """Mirror of the C++ (item, error, ignore, eof) quad."""

    def __init__(self, item: Item, error: bool, ignore: bool, eof: bool):
        self.item, self.error, self.ignore, self.eof = item, error, ignore, eof

    def __repr__(self):
        return (f"Result(id={self.item.id()!r}, name={self.item.name!r}, "
                f"error={self.error}, ignore={self.ignore}, eof={self.eof})")


def _apply(item: Item, index: int, value: str) -> bool:
    """Mirror of updateRemoteSnapshotItem. Returns False on a numeric parse failure."""
    item.fields[index] = value
    if index == IDX_NAME:
        item.name = value
    if index in (4, 5, 6):          # size, created_at, last_modified_at
        if value == "":
            return True
        try:
            n = int(value)
        except ValueError:
            return False
        if index == 4 and n < 0:    # size must be non-negative
            return False
    return True


def _fields(item: Item, line: str, state: ParsingState) -> bool:
    """Mirror of readRemoteSnapshotItemFields. Returns False to mean 'abandon this line'."""
    for c in line:
        if state.reading_quoted and state.prev_char_quotes:
            if c != "," and c != '"':
                state.index = 0
                state.reading_quoted = False
                return False

        if c == "," and (not state.reading_quoted or state.prev_char_quotes):
            state.reading_quoted = False
            state.prev_char_quotes = False
            if not _apply(item, state.index, state.tmp):
                return False
            state.tmp = ""
            state.index += 1
        elif c == '"':
            if state.index != IDX_NAME:
                return False
            state.double_quote_count += 1
            if not state.reading_quoted:
                state.reading_quoted = True
            else:
                if state.prev_char_quotes:
                    state.prev_char_quotes = False
                    state.tmp += '"'
                else:
                    state.prev_char_quotes = True
        else:
            state.tmp += c
    return True


class Parser:
    """Mirror of getItem, driven by a list of lines the way stringstream feeds it."""

    def __init__(self, lines):
        self.lines = list(lines)
        self.pos = 0
        self.ignore_first = True

    def _next_line(self):
        if self.pos >= len(self.lines):
            return ""
        line = self.lines[self.pos]
        self.pos += 1
        return line

    def get_item(self) -> Result:
        item = Item()
        error = ignore = eof = False

        line = self._next_line()
        if line == "":
            return Result(item, error, ignore, eof)

        if self.ignore_first:
            self.ignore_first = False
            line = self._next_line()
            if line == "":
                return Result(item, error, ignore, eof)

        if line == EOF_DELIMITER:
            return Result(item, error, ignore, True)

        state = ParsingState()
        while state.read_next_line:
            state.read_next_line = False
            if not _fields(item, line, state):
                # The C++ checks for an escaped quote after parsing, then ignores the line.
                if '\\"' in line:
                    if state.index == IDX_NAME and item.name == "":
                        item.name = state.tmp
                    return Result(item, error, True, eof)
                return Result(item, error, True, eof)

            if '\\"' in line:
                if state.index == IDX_NAME and item.name == "":
                    item.name = state.tmp
                return Result(item, error, True, eof)

            if state.reading_quoted:
                if self.pos >= len(self.lines):
                    return Result(item, True, ignore, eof)
                state.tmp += "\n"
                state.read_next_line = True
                line = self._next_line()

        if state.index < N_COLUMNS - 1:
            return Result(item, error, True, eof)

        if not _apply(item, state.index, state.tmp):
            return Result(item, True, ignore, eof)

        return Result(item, error, ignore, eof)
