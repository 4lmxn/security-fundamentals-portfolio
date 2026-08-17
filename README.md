# authlog-triage

A command-line tool that reads a Linux `auth.log`, detects three classic SSH abuse
patterns, and maps every finding to the **control objective it evidences** — so the
output is usable both as a security alert and as an audit artefact.

Pure Python 3.9+ standard library. No dependencies, no network calls, read-only on
the input file.

```bash
python3 authlog_triage.py samples/auth.log --year 2026
```

---

## What it detects

| Detection | Rule | Risk rating |
|---|---|---|
| `SSH_BRUTE_FORCE` | A burst of failed logins from one source IP — consecutive failures separated by ≤ `--window` seconds form one burst; a burst of ≥ `--threshold` failures is reported once with its true count | **High** if ≥ 2× threshold, else **Medium** |
| `SUCCESS_AFTER_FAILURES` | A successful login from a source IP that failed ≥ `--min-failures` times within the preceding `--window` seconds | **High** — the guessing may have worked |
| `OFF_HOURS_LOGIN` | A *successful* login outside defined business hours or working days | **Medium** if the account is privileged or the source is external, else **Low** |

Failed off-hours attempts are deliberately not reported separately — they are already
covered by the brute-force rule, and duplicating them inflates the finding count
without adding information.

### Why "external" is not `ipaddress.is_private`

Python's `is_private` also returns `True` for IETF-reserved documentation ranges
(`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`). The tool therefore uses an
explicit RFC 1918 / loopback / link-local list, so a genuinely external source is
never mislabelled as trusted corporate space.

---

## Output

Every finding carries: **timestamp, source IP, event type, risk rating, control
objective**, a human-readable detail line, and the raw log lines it was derived from
(the evidence trail, included in JSON output).

```
TIMESTAMP           SOURCE IP        EVENT TYPE              RISK    CONTROL OBJECTIVE
--------------------------------------------------------------------------------------
2026-08-17 11:14:50 203.0.113.45     SUCCESS_AFTER_FAILURES  High    ISO/IEC 27001:2022 A.8.16 Monitoring activities
                    -> successful password login as 'backup' after 8 failed attempt(s) from the same source within 600s - possible credential compromise
                       also evidences: ISO/IEC 27001:2022 A.5.25 Assessment and decision on information security events
                       also evidences: NCA ECC-1:2018 2-12 Event Logs and Monitoring Management
                       also evidences: NCA ECC-1:2018 2-13 Cybersecurity Incident and Threat Management

2026-08-17 13:28:11 198.51.100.23    SSH_BRUTE_FORCE         High    ISO/IEC 27001:2022 A.8.16 Monitoring activities
                    -> 12 failed SSH logins in 487s (1 account(s): root); source is external
                       ...
```

The run ends with a **control coverage appendix** listing every objective the run
produced evidence for — the part an auditor actually asks for.

`--json` emits the same findings machine-readably, with the full evidence lines,
for ingestion into a SIEM, a ticket, or an evidence repository.

---

## Why this matters for compliance / GRC

Most frameworks do not ask "do you have logs?" — they ask whether logs are
**reviewed**, whether anomalies are **detected**, and whether you can **show the
evidence**. A log file nobody analyses satisfies none of that.

This tool closes that gap in the smallest useful way:

- **ISO/IEC 27001:2022 A.8.16 — Monitoring activities.** Requires networks, systems
  and applications to be monitored for anomalous behaviour with appropriate action
  taken. Each finding is a concrete instance of that monitoring being performed.
- **ISO/IEC 27001:2022 A.8.5 — Secure authentication.** Brute-force volume against
  an exposed SSH service is direct evidence on the effectiveness (or absence) of
  authentication hardening such as rate limiting, key-only auth, or fail2ban.
- **ISO/IEC 27001:2022 A.5.15 — Access control.** Off-hours and privileged access
  demonstrate whether access is genuinely restricted to business need.
- **ISO/IEC 27001:2022 A.5.25 — Assessment and decision on information security
  events.** The risk rating is the triage decision: which events get escalated to
  incidents.
- **NCA ECC-1:2018 2-12 — Event Logs and Monitoring Management.** Mandates
  collection, protection and *analysis* of event logs, with particular emphasis on
  remote access and privileged accounts.
- **NCA ECC-1:2018 2-13 — Cybersecurity Incident and Threat Management.** A
  post-brute-force success is exactly the trigger condition an incident process is
  supposed to catch.
- **NCA ECC-1:2018 2-2 / 2-3 — Identity and Access Management.** Off-hours `root`
  logins and repeated attempts against privileged accounts are the standard test of
  these controls.

Practical uses: monthly log-review evidence for an ISO 27001 internal audit; the
first triage pass during incident response; a pipeline gate (`--fail-on high`) that
fails a build or a scheduled job when a High-risk pattern appears on a host.

The control mapping lives in one dictionary (`CONTROLS` in `authlog_triage.py`) —
add SOC 2 CC7.2, PCI DSS 10.x, or an internal control ID in a few lines.

---

## Usage

```
python3 authlog_triage.py LOGFILE [options]      # use - for stdin

  --json                     emit findings as JSON (includes raw evidence lines)
  --threshold N              failed logins per burst that count as brute force  (default: 5)
  --window SECONDS           correlation window                                 (default: 600)
  --min-failures N           failures before a success to flag it               (default: 3)
  --business-hours HH:MM-HH:MM                                                  (default: 08:00-18:00)
  --workdays 0-4             working days, Mon=0 .. Sun=6 (range or list)       (default: 0-4)
  --year YYYY                syslog omits the year                              (default: current year)
  --fail-on {never,low,medium,high}   exit 1 when a finding at or above this
                             risk exists, for use as a CI gate                  (default: never)
```

Examples:

```bash
# Sample log shipped with the repo
python3 authlog_triage.py samples/auth.log --year 2026

# A real host, stricter threshold, JSON to an evidence file
sudo python3 authlog_triage.py /var/log/auth.log --threshold 3 --json > evidence-$(date +%F).json

# 24/7 operation: only flag brute force and post-compromise success, never off-hours
python3 authlog_triage.py /var/log/auth.log --business-hours 00:00-24:00 --workdays 0-6

# Pipeline gate
python3 authlog_triage.py /var/log/auth.log --fail-on high || echo "escalate to SOC"

# Rotated logs
zcat /var/log/auth.log.2.gz | python3 authlog_triage.py - --year 2026
```

Exit codes: `0` success, `1` risk gate tripped (`--fail-on`), `2` file unreadable.

---

## Repo structure

```
.
├── authlog_triage.py              # the CLI: parser, three detections, control mapping, output
├── samples/auth.log               # synthetic log with all three patterns + benign noise
├── tests/test_authlog_triage.py   # self-checks, no test framework required
└── README.md
```

The sample log deliberately includes traps: `Invalid user` lines that duplicate
`Failed password` lines, `sudo`/`CRON`/`systemd-logind` entries, a preauth error,
and a single failure followed by a success — all of which must **not** produce
findings or inflate counts.

## Tests

```bash
python3 tests/test_authlog_triage.py
```

Covers parsing precision (30 auth events extracted, noise ignored), each detection
against the sample log, internal-vs-external classification, syslog year rollover
across 31 Dec, and CLI exit codes.

---

## Limitations (stated deliberately)

- **OpenSSH `sshd` only.** Other PAM sources (`su`, `sudo`, `login`) are parsed out
  of scope; adding them means extending two regexes.
- **Syslog omits the year.** Supply `--year` for archived logs. Rollover across 31
  Dec is detected within a single file, but a file starting mid-year still needs the
  correct `--year`.
- **Single host, single file.** No cross-host correlation and no state between runs,
  so a slow brute force spread across rotated files is not stitched together.
- **Timestamps are local host time**, with no timezone normalisation.
- **Detection is heuristic.** A legitimate admin fat-fingering a password five times
  looks identical to a slow brute force at the log layer; tune `--threshold` per
  host and treat findings as triage input, not verdicts.
- **No findings ≠ no attack.** Confirm the log actually covers the intended period
  before recording a clean run as evidence.
