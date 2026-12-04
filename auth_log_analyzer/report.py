
"""Render an Analysis as a terminal report or a CSV table."""

from __future__ import annotations

import csv
from io import StringIO

from .detect import Analysis


def format_report(analysis: Analysis, fail_threshold: int) -> str:
    """Build a plain-text report."""
    lines = [
        "Authentication log report",
        "-------------------------",
        f"Events parsed:     {analysis.total_events}",
        f"Failed attempts:   {analysis.failed}",
        f"Accepted logins:   {analysis.accepted}",
        f"Unique source IPs: {analysis.unique_ips}",
        f"Unique usernames:  {analysis.unique_users}",
        f"Fail threshold:    {fail_threshold}",
        "",
        "Top source IPs by failures:",
    ]
    if analysis.fails_by_ip:
        # Sort by count (highest first), then by IP so the order is stable.
        ranked = sorted(
            analysis.fails_by_ip.items(),
            key=lambda item: (-item[1], item[0]),
        )
        for ip, count in ranked[:10]:
            lines.append(f"  {count:4d}  {ip}")
    else:
        lines.append("  (none)")

    lines.append("")
    lines.append("Findings:")
    if not analysis.findings:
        lines.append("  No rules fired at the current threshold.")
    else:
        for item in analysis.findings:
            mark = "!" if item.severity == "warn" else "i"
            lines.append(f"  [{mark}] {item.title}")
            lines.append(f"      {item.detail}")

    lines.append("")
    lines.append(
        "Limitation: this tool only reads the log you gave it. "
        "It cannot tell you with certainty that an event was an attack."
    )
    return "\n".join(lines)


def format_csv(analysis: Analysis) -> str:
    """Build a CSV string of the findings, one row per finding."""
    buffer = StringIO()
    writer = csv.writer(buffer)
    writer.writerow(["code", "severity", "ip", "username", "title", "detail"])
    for item in analysis.findings:
        writer.writerow(
            [
                item.code,
                item.severity,
                item.ip or "",
                item.username or "",
                item.title,
                item.detail,
            ]
        )
    return buffer.getvalue()
