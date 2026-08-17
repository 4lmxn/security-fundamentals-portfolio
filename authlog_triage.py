#!/usr/bin/env python3
"""authlog-triage - detect suspicious SSH authentication activity in a Linux auth.log
and map each finding to the control objective it evidences.

Standard library only. Read-only: the input log is never modified.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import re
import sys
from dataclasses import dataclass, field, asdict
from datetime import datetime, timedelta

# --- control catalogue -------------------------------------------------------
# Each detection maps to the control objective an auditor would accept it as
# evidence for. Primary control is listed first and shown in the table.
CONTROLS: dict[str, list[str]] = {
    "SSH_BRUTE_FORCE": [
        "ISO/IEC 27001:2022 A.8.16 Monitoring activities",
        "ISO/IEC 27001:2022 A.8.5 Secure authentication",
        "NCA ECC-1:2018 2-12 Event Logs and Monitoring Management",
        "NCA ECC-1:2018 2-3 Identity and Access Management",
    ],
    "SUCCESS_AFTER_FAILURES": [
        "ISO/IEC 27001:2022 A.8.16 Monitoring activities",
        "ISO/IEC 27001:2022 A.5.25 Assessment and decision on information security events",
        "NCA ECC-1:2018 2-12 Event Logs and Monitoring Management",
        "NCA ECC-1:2018 2-13 Cybersecurity Incident and Threat Management",
    ],
    "OFF_HOURS_LOGIN": [
        "ISO/IEC 27001:2022 A.8.16 Monitoring activities",
        "ISO/IEC 27001:2022 A.5.15 Access control",
        "NCA ECC-1:2018 2-12 Event Logs and Monitoring Management",
        "NCA ECC-1:2018 2-2 Identity and Access Management (privileged access)",
    ],
}

RISK_ORDER = {"Low": 0, "Medium": 1, "High": 2}

# --- parsing -----------------------------------------------------------------
# Aug 17 11:12:02 srv-app-01 sshd[1611]: Failed password for invalid user admin from 203.0.113.45 port 52301 ssh2
SYSLOG_LINE = re.compile(
    r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+sshd\[(?P<pid>\d+)\]:\s+(?P<msg>.*)$"
)
FAILED = re.compile(
    r"^Failed (?P<method>password|publickey) for (?:invalid user )?(?P<user>\S+) "
    r"from (?P<ip>\S+) port \d+"
)
ACCEPTED = re.compile(
    r"^Accepted (?P<method>password|publickey) for (?P<user>\S+) from (?P<ip>\S+) port \d+"
)


@dataclass(frozen=True)
class AuthEvent:
    timestamp: datetime
    host: str
    user: str
    source_ip: str
    method: str
    outcome: str  # "failed" | "accepted"
    raw: str


@dataclass
class Finding:
    timestamp: str
    source_ip: str
    event_type: str
    risk: str
    control_objective: str
    controls: list[str]
    detail: str
    evidence: list[str] = field(default_factory=list)


def parse_log(lines, year: int) -> tuple[list[AuthEvent], int]:
    """Return (events, skipped_malformed). Non-sshd and non-auth lines are ignored,
    not counted as malformed - auth.log is a mixed-source file by design."""
    events: list[AuthEvent] = []
    malformed = 0
    previous: datetime | None = None
    current_year = year

    for line in lines:
        line = line.rstrip("\n")
        header = SYSLOG_LINE.match(line)
        if not header:
            continue

        msg = header.group("msg")
        match = FAILED.match(msg)
        outcome = "failed"
        if not match:
            match = ACCEPTED.match(msg)
            outcome = "accepted"
        if not match:
            continue  # sshd noise: "Invalid user", "Server listening", preauth errors

        try:
            timestamp = datetime.strptime(
                f"{current_year} {header.group('ts')}", "%Y %b %d %H:%M:%S"
            )
        except ValueError:
            malformed += 1
            continue

        # Syslog omits the year. A backwards jump of more than a day means the log
        # rolled over into the next year.
        if previous and timestamp < previous - timedelta(days=1):
            current_year += 1
            timestamp = timestamp.replace(year=current_year)
        previous = timestamp

        events.append(
            AuthEvent(
                timestamp=timestamp,
                host=header.group("host"),
                user=match.group("user"),
                source_ip=match.group("ip"),
                method=match.group("method"),
                outcome=outcome,
                raw=line,
            )
        )

    return events, malformed


# --- helpers -----------------------------------------------------------------
# "Internal" means the corporate estate, so this is an explicit RFC1918/loopback
# list rather than ipaddress.is_private - that property also covers IETF-reserved
# ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24 ...), which would make
# genuinely external sources look trusted.
INTERNAL_NETWORKS = tuple(
    ipaddress.ip_network(cidr) for cidr in (
        "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
        "127.0.0.0/8", "169.254.0.0/16",
        "fc00::/7", "::1/128", "fe80::/10",
    )
)


def is_external(ip: str) -> bool:
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return True  # hostname instead of IP - treat as untrusted
    return not any(address in net for net in INTERNAL_NETWORKS
                   if address.version == net.version)


def group_by_ip(events: list[AuthEvent]) -> dict[str, list[AuthEvent]]:
    grouped: dict[str, list[AuthEvent]] = {}
    for event in events:
        grouped.setdefault(event.source_ip, []).append(event)
    for bucket in grouped.values():
        bucket.sort(key=lambda e: e.timestamp)
    return grouped


def finding(event_type: str, timestamp: datetime, ip: str, risk: str, detail: str,
            evidence: list[str]) -> Finding:
    controls = CONTROLS[event_type]
    return Finding(
        timestamp=timestamp.strftime("%Y-%m-%d %H:%M:%S"),
        source_ip=ip,
        event_type=event_type,
        risk=risk,
        control_objective=controls[0],
        controls=controls,
        detail=detail,
        evidence=evidence,
    )


# --- detections --------------------------------------------------------------
def detect_brute_force(events: list[AuthEvent], threshold: int, window: int) -> list[Finding]:
    """Consecutive failures from one IP separated by <= window seconds form one burst.
    A burst of `threshold` or more failures is reported once, with the real count."""
    findings = []
    for ip, bucket in group_by_ip([e for e in events if e.outcome == "failed"]).items():
        burst: list[AuthEvent] = []
        for event in bucket + [None]:  # sentinel flushes the final burst
            if burst and (event is None or
                          (event.timestamp - burst[-1].timestamp).total_seconds() > window):
                if len(burst) >= threshold:
                    users = sorted({e.user for e in burst})
                    span = int((burst[-1].timestamp - burst[0].timestamp).total_seconds())
                    risk = "High" if len(burst) >= threshold * 2 else "Medium"
                    findings.append(finding(
                        "SSH_BRUTE_FORCE", burst[-1].timestamp, ip, risk,
                        f"{len(burst)} failed SSH logins in {span}s "
                        f"({len(users)} account(s): {', '.join(users[:5])}"
                        f"{'...' if len(users) > 5 else ''}); "
                        f"source is {'external' if is_external(ip) else 'internal'}",
                        [e.raw for e in burst],
                    ))
                burst = []
            if event is not None:
                burst.append(event)
    return findings


def detect_success_after_failures(events: list[AuthEvent], min_failures: int,
                                  window: int) -> list[Finding]:
    """A successful login from an IP that failed `min_failures` times in the
    preceding window - the classic 'the guessing worked' signal."""
    findings = []
    for ip, bucket in group_by_ip(events).items():
        recent_failures: list[AuthEvent] = []
        for event in bucket:
            recent_failures = [
                f for f in recent_failures
                if (event.timestamp - f.timestamp).total_seconds() <= window
            ]
            if event.outcome == "failed":
                recent_failures.append(event)
                continue
            if len(recent_failures) >= min_failures:
                findings.append(finding(
                    "SUCCESS_AFTER_FAILURES", event.timestamp, ip, "High",
                    f"successful {event.method} login as '{event.user}' after "
                    f"{len(recent_failures)} failed attempt(s) from the same source "
                    f"within {window}s - possible credential compromise",
                    [f.raw for f in recent_failures] + [event.raw],
                ))
                recent_failures = []
    return findings


def detect_off_hours(events: list[AuthEvent], start: int, end: int,
                     workdays: set[int]) -> list[Finding]:
    """Successful logins outside defined business hours. Failed off-hours attempts
    are already covered by the brute-force detection."""
    findings = []
    for event in events:
        if event.outcome != "accepted":
            continue
        weekend = event.timestamp.weekday() not in workdays
        outside = not (start <= event.timestamp.hour < end)
        if not (weekend or outside):
            continue
        privileged = event.user in {"root", "admin"}
        risk = "Medium" if privileged or is_external(event.source_ip) else "Low"
        reason = "outside working days" if weekend else "outside working hours"
        findings.append(finding(
            "OFF_HOURS_LOGIN", event.timestamp, event.source_ip, risk,
            f"successful login as '{event.user}' at "
            f"{event.timestamp.strftime('%a %H:%M')} ({reason}, "
            f"policy {start:02d}:00-{end:02d}:00); "
            f"{'privileged account; ' if privileged else ''}"
            f"source is {'external' if is_external(event.source_ip) else 'internal'}",
            [event.raw],
        ))
    return findings


def analyse(events: list[AuthEvent], args) -> list[Finding]:
    findings = (
        detect_brute_force(events, args.threshold, args.window)
        + detect_success_after_failures(events, args.min_failures, args.window)
        + detect_off_hours(events, args.start_hour, args.end_hour, args.workdays)
    )
    findings.sort(key=lambda f: (-RISK_ORDER[f.risk], f.timestamp))
    return findings


# --- output ------------------------------------------------------------------
def render_table(findings: list[Finding], events: list[AuthEvent], malformed: int,
                 source: str) -> str:
    out = [
        "SSH AUTHENTICATION LOG TRIAGE",
        f"source file : {source}",
        f"parsed      : {len(events)} SSH auth events"
        + (f" ({malformed} unparsable timestamps skipped)" if malformed else ""),
        f"findings    : {len(findings)} "
        f"(High: {sum(f.risk == 'High' for f in findings)}, "
        f"Medium: {sum(f.risk == 'Medium' for f in findings)}, "
        f"Low: {sum(f.risk == 'Low' for f in findings)})",
        "",
    ]
    if not findings:
        out.append("No findings. Note: absence of findings is not proof of absence of "
                   "attack - confirm the log covers the intended period.")
        return "\n".join(out)

    header = f"{'TIMESTAMP':<20}{'SOURCE IP':<17}{'EVENT TYPE':<24}{'RISK':<8}CONTROL OBJECTIVE"
    out += [header, "-" * len(header)]
    for f in findings:
        out.append(
            f"{f.timestamp:<20}{f.source_ip:<17}{f.event_type:<24}{f.risk:<8}"
            f"{f.control_objective}"
        )
        out.append(f"{'':<20}{'-> ' + f.detail}")
        for control in f.controls[1:]:
            out.append(f"{'':<20}{'   also evidences: ' + control}")
        out.append("")

    covered = sorted({c for f in findings for c in f.controls})
    out += ["CONTROL OBJECTIVES EVIDENCED BY THIS RUN", "-" * 40]
    out += [f"  - {c}" for c in covered]
    return "\n".join(out)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="authlog-triage",
        description="Detect brute-force, post-brute-force success and off-hours SSH "
                    "logins in a Linux auth.log, mapped to ISO 27001 / NCA ECC controls.",
    )
    parser.add_argument("logfile", help="path to auth.log (use - for stdin)")
    parser.add_argument("--json", action="store_true", help="emit findings as JSON")
    parser.add_argument("--threshold", type=int, default=5,
                        help="failed logins per burst that count as brute force (default: 5)")
    parser.add_argument("--window", type=int, default=600,
                        help="correlation window in seconds (default: 600)")
    parser.add_argument("--min-failures", type=int, default=3, dest="min_failures",
                        help="failures before a success to flag it (default: 3)")
    parser.add_argument("--business-hours", default="08:00-18:00",
                        help="business hours as HH:MM-HH:MM (default: 08:00-18:00)")
    parser.add_argument("--workdays", default="0-4",
                        help="working days as Mon=0..Sun=6 range or list (default: 0-4)")
    parser.add_argument("--year", type=int, default=datetime.now().year,
                        help="year for syslog timestamps, which omit it (default: current)")
    parser.add_argument("--fail-on", choices=["never", "low", "medium", "high"],
                        default="never",
                        help="exit 1 when a finding at or above this risk exists "
                             "(default: never) - for use as a CI/pipeline gate")
    args = parser.parse_args(argv)

    try:
        start, end = args.business_hours.split("-")
        args.start_hour, args.end_hour = int(start.split(":")[0]), int(end.split(":")[0])
        if not 0 <= args.start_hour < args.end_hour <= 24:
            raise ValueError
    except ValueError:
        parser.error(f"invalid --business-hours: {args.business_hours!r} (expected HH:MM-HH:MM)")

    try:
        if "-" in args.workdays:
            first, last = (int(d) for d in args.workdays.split("-"))
            args.workdays = set(range(first, last + 1))
        else:
            args.workdays = {int(d) for d in args.workdays.split(",")}
        if not args.workdays <= set(range(7)):
            raise ValueError
    except ValueError:
        parser.error(f"invalid --workdays: {args.workdays!r} (expected e.g. 0-4 or 0,1,2)")

    try:
        if args.logfile == "-":
            events, malformed = parse_log(sys.stdin, args.year)
        else:
            with open(args.logfile, "r", errors="replace") as handle:
                events, malformed = parse_log(handle, args.year)
    except OSError as error:
        print(f"error: cannot read {args.logfile}: {error}", file=sys.stderr)
        return 2

    findings = analyse(events, args)

    if args.json:
        print(json.dumps({
            "source": args.logfile,
            "generated_at": datetime.now().isoformat(timespec="seconds"),
            "events_parsed": len(events),
            "unparsable_timestamps": malformed,
            "findings": [asdict(f) for f in findings],
        }, indent=2))
    else:
        print(render_table(findings, events, malformed, args.logfile))

    if args.fail_on != "never":
        gate = RISK_ORDER[args.fail_on.capitalize()]
        if any(RISK_ORDER[f.risk] >= gate for f in findings):
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
