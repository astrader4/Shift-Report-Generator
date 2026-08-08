# Automated Security Shift Report Generator

This project is the fourth in a series of security-focused labs building toward a SOC analyst skill set:
- Project 1: [Windows Failed Login Analyzer](https://github.com/astrader4/windows-failed-login-analyzer) – parsed and normalized Event ID 4625 logs into a CSV
- Project 2: [SOC-Style Detection](https://github.com/astrader4/SOC-style-detection) – applied a sliding-window threshold to flag brute-force patterns
- Project 3: [SIEM Alert Lab](https://github.com/astrader4/SIEM-alert-lab) – ingested the normalized data into Splunk and built a live threshold-based alert rule
- **Project 4 (this repo):** Rolls Project 1's data and Project 2's threshold into a single-command, automated shift report

## What this project does
- Reads the normalized failed-login CSV produced by Project 1 (failed_logins_normalized.csv)
- Totals all failed login events for the shift
- Breaks down events by host/computer
- Breaks down events by LOCAL vs REMOTE origin
- Breaks down events by failure reason
- Flags any individual IP or host that hits 5+ failed events, using the same threshold as Project 2
- Prints a formatted, SOC-shift-report-style summary to the console
- Auto-exports a timestamped, archivable .txt report on every run

## Why automated shift reporting matters
- SOC shifts hand off constantly, and a clear, consistent report is how risk context survives the handoff instead of getting lost between analysts
- Manually re-reading a raw CSV every shift is slow, easy to skip under time pressure, and produces an inconsistent record from one analyst to the next
- This tool turns that manual review into a single command: it takes Project 1's normalized data and Project 2's threshold logic and produces a timestamped, audit-ready report automatically, so every shift leaves behind the same structured record instead of an ad hoc glance at the log

## How the script works
- Loads events from failed_logins_normalized.csv
- Computes the total failed login count, and per-host, per-origin, and per-failure-reason breakdowns
- Counts events per IP and per host independently, then flags any that meet or exceed the 5-event threshold (same threshold as Project 2 and Project 3)
- Assembles all sections into one formatted report
- Prints the report to the console and writes it to a timestamped file (shift_report_YYYY-MM-DD_HHMM.txt), so every run produces a new, archivable record instead of overwriting the last one

## Example output
```text
==================================================
 SECURITY SHIFT REPORT
 Generated: 2026-08-08 18:41 UTC
 Source: failed_logins_normalized.csv
==================================================

SUMMARY
  Total failed login events: 13

BREAKDOWN BY HOST
  AkanesPC: 13

BREAKDOWN BY ORIGIN
  LOCAL: 13

TOP OFFENDERS (>= 5 events)
  [FLAG] IP 127.0.0.1 - 13 events
  [FLAG] Host AkanesPC - 13 events

BREAKDOWN BY FAILURE REASON
  Unknown user name or bad password: 13
==================================================
```
(See sample_output.txt for a full sample run committed alongside this script.)

## Usage
```text
python shift_report.py
```
- Update INPUT_FILE at the top of the script if the CSV lives somewhere else
- Each run prints the report to the console and drops a new shift_report_<date>_<time>.txt in the project folder
- Generated shift_report_*.txt files are gitignored; sample_output.txt is the one report kept in version control as proof of a real run
