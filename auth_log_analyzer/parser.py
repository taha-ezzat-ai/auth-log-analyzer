
"""Parse one simplified sshd-style log line at a time.

The format we accept is documented and small, so a beginner can follow it:

    2026-12-01T02:01:15Z testhost sshd[1101]: Failed password for root from 192.0.2.10 port 54321 ssh2

or, for a username that does not exist:

    2026-12-01T03:10:00Z testhost sshd[1300]: Failed password for invalid user oracle from 198.51.100.20 port 22 ssh2

or a successful login:

    2026-12-01T02:07:01Z testhost sshd[1200]: Accepted password for root from 192.0.2.10 port 54321 ssh2

Lines that do not match are skipped, not treated as a crash.
We keep timestamps in UTC (the trailing Z means UTC).
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
import re
from typing import Iterable, Iterator, List, TextIO

# One regular expression for the whole line.
# Named groups (?P<name>...) let us read fields by name later.
# The "invalid user" words are optional: (?:invalid user )?
LINE_RE = re.compile(
    r"^"
    r"(?P<ts>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z) "
    r"(?P<host>\S+) "
    r"sshd\[(?P<pid>\d+)\]: "
    r"(?P<action>Accepted|Failed) password for "
    r"(?:invalid user )?(?P<user>\S+) "
    r"from (?P<ip>\S+) "
    r"port (?P<port>\d+)"
    r".*$"
)

# ISO timestamps in our samples look like 2026-12-01T02:01:15Z
TS_FORMAT = "%Y-%m-%dT%H:%M:%SZ"


@dataclass(frozen=True)
class Event:
    """One parsed login attempt (failed or accepted)."""

    timestamp: datetime
    host: str
    pid: int
    action: str  # "Failed" or "Accepted"
    username: str
    ip: str
    port: int
    # True when the line said "invalid user".
    invalid_user: bool
    # The original text, kept for debugging and tests.
    raw: str

    @property
    def success(self) -> bool:
        """Shortcut: True when the attempt was accepted."""
        return self.action == "Accepted"


def parse_line(line: str) -> Event | None:
    """Return an Event, or None if the line is not a login attempt we understand."""
    # Remove the newline, but keep the rest of the text exactly.
    raw = line.rstrip("\n")
    if not raw or raw.lstrip().startswith("#"):
        # Empty lines and comment lines are intentionally ignored.
        return None

    match = LINE_RE.match(raw)
    if not match:
        return None

    # strptime turns the text timestamp into a datetime object.
    timestamp = datetime.strptime(match.group("ts"), TS_FORMAT).replace(
        tzinfo=timezone.utc
    )
    invalid_user = "invalid user" in raw
    return Event(
        timestamp=timestamp,
        host=match.group("host"),
        pid=int(match.group("pid")),
        action=match.group("action"),
        username=match.group("user"),
        ip=match.group("ip"),
        port=int(match.group("port")),
        invalid_user=invalid_user,
        raw=raw,
    )


def parse_lines(lines: Iterable[str]) -> List[Event]:
    """Parse many lines and skip the ones that do not match."""
    events: List[Event] = []
    for line in lines:
        event = parse_line(line)
        if event is not None:
            events.append(event)
    return events


def parse_file(path: Path | str) -> List[Event]:
    """Open a log file and parse every line."""
    file_path = Path(path)
    with file_path.open("r", encoding="utf-8") as handle:
        return parse_stream(handle)


def parse_stream(handle: TextIO) -> List[Event]:
    """Parse an already-open file object (useful for tests)."""
    return parse_lines(handle)


def iter_events(path: Path | str) -> Iterator[Event]:
    """Yield events one by one, for very large files (not required here)."""
    file_path = Path(path)
    with file_path.open("r", encoding="utf-8") as handle:
        for line in handle:
            event = parse_line(line)
            if event is not None:
                yield event
