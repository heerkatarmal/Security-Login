# SecureLog – Real Log File Analyzer

A Python command-line learning project that parses authentication log records, counts failed and successful logins by IP address, flags repeated failures using a configurable threshold, and optionally exports a CSV summary.

> This analyzes a supplied file. It does not monitor a live network, block IPs, or prove malicious activity. The included log is synthetic sample data.

## Features
- Parse login records from a text file.
- Validate IP addresses and `FAILED` / `SUCCESS` statuses.
- Count login outcomes by IP address.
- Flag IPs at or above a configurable failed-login threshold.
- Skip malformed lines and report their count.
- Export a CSV summary.
- Automated unit tests; no third-party dependencies.

## Requirements
Python 3.9+.

## Log format
One event per line: `IP_ADDRESS STATUS [USERNAME] [TIMESTAMP]`

Example:
```text
192.168.1.20 FAILED admin 2026-12-02T10:00:00
192.168.1.20 SUCCESS admin 2026-12-02T10:02:00
```
Only the first two fields are used by the current analyzer.

## Run (Windows PowerShell)
```powershell
py main.py
py main.py --threshold 5
py main.py --log-file security.log --threshold 2 --csv security_report.csv
py -m unittest -v
```

## Detection rule
An IP is marked suspicious when `failed_attempts >= threshold`. The default threshold is 2. This is a basic rule for learning and triage, not a complete intrusion-detection system.

## Limitations and future work
The tool uses a simple custom format, counts all events in the file (no time window), and does not monitor live systems or block addresses. Possible extensions: timestamp-window detection, syslog/JSON parsing, dashboards, notifications, and SIEM integration in a controlled lab.

## Responsible use
Analyze only logs you own or are authorized to review. Sanitize usernames, internal addresses, and other sensitive information before publishing real logs.
