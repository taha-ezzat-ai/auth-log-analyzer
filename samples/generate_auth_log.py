
"""Optional helper that reprints the bundled sample format.

The committed file samples/auth.log is already generated.
This script is here so you can read how a synthetic log is built.
It only prints to standard output; it does not touch your computer's real logs.
"""

from datetime import datetime, timedelta, timezone


def main() -> None:
    print("# Run this project against samples/auth.log instead of real logs.")
    start = datetime(2026, 12, 1, 2, 1, 15, tzinfo=timezone.utc)
    print("# Example line:")
    stamp = start.strftime("%Y-%m-%dT%H:%M:%SZ")
    print(
        f"{stamp} testhost sshd[1101]: Failed password for root "
        "from 192.0.2.10 port 54000 ssh2"
    )


if __name__ == "__main__":
    main()
