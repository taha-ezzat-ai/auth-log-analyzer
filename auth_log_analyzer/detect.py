
"""Turn a list of Events into findings a human can read.

These rules are intentionally simple. A real security operations centre
uses richer context (asset lists, threat intel, user behaviour). This
tool only looks at patterns inside one synthetic log file.
"""

from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass
from datetime import timedelta
from typing import Dict, List, Sequence

from .parser import Event


@dataclass(frozen=True)
class Finding:
    """One suspicious or noteworthy pattern in the log."""

    code: str
    severity: str  # "info" or "warn"
    title: str
    detail: str
    ip: str | None = None
    username: str | None = None


@dataclass
class Analysis:
    """All counts and findings for one log file."""

    total_events: int
    failed: int
    accepted: int
    unique_ips: int
    unique_users: int
    fails_by_ip: Dict[str, int]
    fails_by_user: Dict[str, int]
    findings: List[Finding]


def analyze_events(
    events: Sequence[Event],
    fail_threshold: int = 8,
    burst_window_seconds: int = 120,
) -> Analysis:
    """Apply the detection rules and return an Analysis.

    fail_threshold: flag an IP or username with at least this many failures.
    burst_window_seconds: look for a cluster of failures in this many seconds
    followed by a success from the same IP (a simple "then they got in" story).
    """
    failed_events = [e for e in events if not e.success]
    accepted_events = [e for e in events if e.success]

    fails_by_ip: Counter[str] = Counter(e.ip for e in failed_events)
    fails_by_user: Counter[str] = Counter(e.username for e in failed_events)
    findings: List[Finding] = []

    # Rule 1: an IP with many failed attempts.
    for ip, count in fails_by_ip.most_common():
        if count >= fail_threshold:
            findings.append(
                Finding(
                    code="ip_many_failures",
                    severity="warn",
                    title=f"Many failed logins from {ip}",
                    detail=f"{count} failed attempts came from {ip} (threshold is {fail_threshold}).",
                    ip=ip,
                )
            )

    # Rule 2: a username with many failures (could be a targeted account).
    for user, count in fails_by_user.most_common():
        if count >= fail_threshold:
            findings.append(
                Finding(
                    code="user_many_failures",
                    severity="warn",
                    title=f"Many failed logins for user {user!r}",
                    detail=f"{count} failed attempts used the username {user!r}.",
                    username=user,
                )
            )

    # Rule 3: failures from one IP, then a success from the same IP
    # shortly afterwards. This is a teaching pattern, not proof of a breach.
    by_ip: Dict[str, List[Event]] = defaultdict(list)
    for event in sorted(events, key=lambda e: e.timestamp):
        by_ip[event.ip].append(event)

    window = timedelta(seconds=burst_window_seconds)
    for ip, group in by_ip.items():
        # Walk through successful events and look backwards at recent failures.
        for index, event in enumerate(group):
            if not event.success:
                continue
            start = event.timestamp - window
            recent_fails = [
                previous
                for previous in group[:index]
                if (not previous.success) and previous.timestamp >= start
            ]
            if len(recent_fails) >= max(3, fail_threshold // 2):
                first = recent_fails[0].timestamp.strftime("%H:%M:%S")
                last = recent_fails[-1].timestamp.strftime("%H:%M:%S")
                findings.append(
                    Finding(
                        code="fail_then_success",
                        severity="warn",
                        title=f"Failures then a success from {ip}",
                        detail=(
                            f"{len(recent_fails)} failed attempts from {ip} "
                            f"between {first} and {last} UTC, then an accepted "
                            f"login for {event.username!r} at "
                            f"{event.timestamp.strftime('%H:%M:%S')} UTC. "
                            "This pattern is worth a closer look; it is not proof."
                        ),
                        ip=ip,
                        username=event.username,
                    )
                )

    # Rule 4: lots of "invalid user" names can mean someone is guessing accounts.
    invalid = [e for e in failed_events if e.invalid_user]
    invalid_names = sorted({e.username for e in invalid})
    if len(invalid_names) >= 5:
        preview = ", ".join(invalid_names[:8])
        findings.append(
            Finding(
                code="many_invalid_users",
                severity="info",
                title="Many unknown usernames were tried",
                detail=(
                    f"{len(invalid_names)} distinct unknown usernames appeared "
                    f"(examples: {preview}). This can look like account scanning."
                ),
            )
        )

    return Analysis(
        total_events=len(events),
        failed=len(failed_events),
        accepted=len(accepted_events),
        unique_ips=len({e.ip for e in events}),
        unique_users=len({e.username for e in events}),
        fails_by_ip=dict(fails_by_ip),
        fails_by_user=dict(fails_by_user),
        findings=findings,
    )
