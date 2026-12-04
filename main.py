"""SecureLog: analyze login events in a text log file."""
import argparse
import csv
import ipaddress
from collections import Counter
from dataclasses import dataclass
from pathlib import Path


@dataclass
class AnalysisResult:
    failed_counts: Counter
    successful_counts: Counter
    total_events: int
    malformed_lines: int


def parse_log_file(log_path: Path) -> AnalysisResult:
    failed, successful = Counter(), Counter()
    total = malformed = 0
    try:
        with log_path.open("r", encoding="utf-8") as handle:
            for raw in handle:
                line = raw.strip()
                if not line or line.startswith("#"):
                    continue
                parts = line.split()
                if len(parts) < 2:
                    malformed += 1
                    continue
                ip, status = parts[0], parts[1].upper()
                try:
                    ipaddress.ip_address(ip)
                except ValueError:
                    malformed += 1
                    continue
                if status not in {"FAILED", "SUCCESS"}:
                    malformed += 1
                    continue
                total += 1
                (failed if status == "FAILED" else successful)[ip] += 1
    except FileNotFoundError:
        raise FileNotFoundError(f"Log file not found: {log_path}") from None
    return AnalysisResult(failed, successful, total, malformed)


def display_report(result: AnalysisResult, threshold: int) -> None:
    ips = sorted(set(result.failed_counts) | set(result.successful_counts))
    print("\n========== SECURELOG SECURITY REPORT ==========")
    print(f"Total valid events: {result.total_events}")
    print(f"Unique IP addresses: {len(ips)}")
    print(f"Malformed lines skipped: {result.malformed_lines}")
    print(f"Alert threshold: {threshold}")
    for ip in ips:
        failed = result.failed_counts[ip]
        success = result.successful_counts[ip]
        status = "ALERT - Suspicious activity" if failed >= threshold else "Normal"
        print(f"\nIP Address: {ip}")
        print(f"Failed Attempts: {failed}")
        print(f"Successful Logins: {success}")
        print(f"Status: {status}")
    print("\n================ ANALYSIS COMPLETED ================")


def export_csv(result: AnalysisResult, threshold: int, output_path: Path) -> None:
    ips = sorted(set(result.failed_counts) | set(result.successful_counts))
    with output_path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow(["ip_address", "failed_attempts", "successful_logins", "status"])
        for ip in ips:
            failed = result.failed_counts[ip]
            success = result.successful_counts[ip]
            writer.writerow([ip, failed, success,
                             "SUSPICIOUS" if failed >= threshold else "NORMAL"])


def main() -> int:
    parser = argparse.ArgumentParser(description="Analyze login events and flag repeated failures.")
    parser.add_argument("--log-file", type=Path, default=Path("security.log"))
    parser.add_argument("--threshold", type=int, default=2)
    parser.add_argument("--csv", type=Path, default=None, help="Optional CSV output path")
    args = parser.parse_args()
    if args.threshold < 1:
        parser.error("--threshold must be at least 1")
    print("========== SECURELOG LOG ANALYZER ==========")
    try:
        result = parse_log_file(args.log_file)
        display_report(result, args.threshold)
        if args.csv:
            export_csv(result, args.threshold, args.csv)
            print(f"CSV report saved to: {args.csv}")
    except (FileNotFoundError, OSError) as exc:
        print(f"ERROR: {exc}")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
