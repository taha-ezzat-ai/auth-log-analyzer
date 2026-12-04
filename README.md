# Authentication Log Analyzer

A small Python tool that reads a **synthetic** sshd-style log, counts failed and accepted logins, and prints simple patterns (noisy IP addresses, bursts of failures followed by a success, lots of unknown usernames).

**This is a learning project.** Read the code, run it on `samples/auth.log`, change a threshold, and then write the "What I learned" section in your own words before you publish the repository. Do not describe the project as work you wrote unaided if you still need the comments to explain it.

## What it does

- Parses a documented, simplified `sshd` log line.
- Skips comments, blank lines, and lines it does not understand.
- Reports counts by IP and by username.
- Flags simple patterns when they cross a threshold you control.
- Can also write the findings to a CSV file.

## What it does not do

- It does not connect to any server.
- It does not prove that an event was an attack. It only describes patterns in the file you gave it.
- It is not a replacement for a real SIEM or SOC toolkit.

## Privacy and ethics

Use only:

- the bundled sample, or
- another synthetic file you write, or
- logs from a virtual machine **you own**.

Do **not** commit real university, work, family, or production logs to git.

The sample uses documentation IP ranges from RFC 5737 (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`).

## How to run

You need Python 3.10 or newer.

```bash
cd auth-log-analyzer
python3 -m venv .venv
source .venv/bin/activate   # on Windows: .venv\Scripts\activate
pip install -r requirements.txt
python -m auth_log_analyzer samples/auth.log
python -m auth_log_analyzer samples/auth.log --threshold-fails 8 --csv findings.csv
```

## Sample output

```text
Authentication log report
-------------------------
Events parsed:     26
Failed attempts:   24
Accepted logins:   2
Unique source IPs: 3
Unique usernames:  10
Fail threshold:    8

Top source IPs by failures:
    14  192.0.2.10
     8  198.51.100.20
     2  203.0.113.5

Findings:
  [!] Many failed logins from 192.0.2.10
      14 failed attempts came from 192.0.2.10 (threshold is 8).
  [!] Many failed logins for user 'root'
      14 failed attempts used the username 'root'.
  [!] Failures then a success from 192.0.2.10
      ... failed attempts from 192.0.2.10 ... then an accepted login for 'root' ...
  [i] Many unknown usernames were tried
      8 distinct unknown usernames appeared ...
```

Read `samples/README.md` for the three invented stories behind those numbers.

## Tests

```bash
pytest
```

## Project layout

```text
auth_log_analyzer/
  parser.py    # turn a line into an Event, or skip it
  detect.py    # counts and simple rules
  report.py    # text and CSV output
  cli.py       # command-line flags
samples/auth.log
EXPLAIN_AR.md
```

## Log format

```text
2026-12-01T02:01:15Z testhost sshd[1101]: Failed password for root from 192.0.2.10 port 54000 ssh2
2026-12-01T03:10:00Z testhost sshd[2000]: Failed password for invalid user oracle from 198.51.100.20 port 22 ssh2
2026-12-01T02:07:01Z testhost sshd[1200]: Accepted password for root from 192.0.2.10 port 54100 ssh2
```

The trailing `Z` on the timestamp means UTC.

## What I learned

> Fill this in yourself after you run the tool, read `EXPLAIN_AR.md`, and change at least one rule or threshold. Write in your own words.

- I learned …
- A pattern the sample log is meant to show is …
- A limitation of this detector is …
- I would / would not commit real logs because …

## License

MIT License. Copyright (c) 2026 Taha Ezzat.

## References

- Python [`re`](https://docs.python.org/3/library/re.html) and [`datetime`](https://docs.python.org/3/library/datetime.html)
- [OpenSSH `sshd` manual](https://man.openbsd.org/sshd.8)
- [OWASP Logging Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html)
- [RFC 5737 documentation IP ranges](https://www.rfc-editor.org/rfc/rfc5737)
