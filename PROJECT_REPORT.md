# SecureLog – Real Log File Analyzer | Project Report

## Abstract
SecureLog is a Python command-line tool that reviews login-event records, counts failed and successful attempts by IP address, and flags IPs whose failed-attempt count reaches a configurable threshold. It can export a CSV summary.

## Problem statement
Repeated authentication failures can be difficult to identify by manually reading large log files. This project automates basic parsing and summarization to highlight events that may need investigation.

## Objectives
1. Read login records from a text file.
2. Validate IP addresses and event statuses.
3. Count failed and successful events per IP.
4. Apply a configurable threshold to flag repeated failures.
5. Skip malformed records and optionally export CSV.

## Tools and technologies
Python 3, Visual Studio Code, command-line terminal, and standard-library modules: `argparse`, `csv`, `ipaddress`, `collections`, `dataclasses`, `pathlib`, and `unittest`.

## Input format
`IP_ADDRESS STATUS [USERNAME] [TIMESTAMP]`
The current program uses the first two fields. `STATUS` must be `FAILED` or `SUCCESS`.

## Methodology
The program reads each non-empty, non-comment line; splits it into fields; validates the IP and status; increments the corresponding counter; compares failed counts with the threshold; and displays or exports a summary.

## Detection logic
Let F(IP) be the number of failed events for an IP and T be the threshold. The program flags an IP when F(IP) >= T. The default T is 2.

## Expected sample result
With the included synthetic log and default threshold:
- 192.168.1.20: 3 failed attempts – flagged.
- 192.168.1.30: 2 failed attempts – flagged.
- 192.168.1.40: 0 failed attempts – normal.
- 192.168.1.50: 1 failed attempt – normal.

## Testing
Run `py -m unittest -v`. Tests cover event counting, malformed input handling, and CSV export.

## Limitations
This version analyzes a supplied file only. It does not monitor live traffic, use a time-based detection window, block IP addresses, or establish that an attack occurred. It supports a simple custom log format.

## Future scope
Add time-window detection, common syslog and JSON formats, alert notifications, a dashboard, and controlled SIEM integration.

## Conclusion
SecureLog demonstrates Python file handling, parsing, validation, aggregation, threshold-based reporting, CSV export, and unit testing as a foundational defensive-security project.
