# BAM Parser + USN Journal Check

Windows forensic reader for Background Activity Moderator (BAM) entries and the
NTFS USN change journal. Collects execution history from
HKLM\SYSTEM\CurrentControlSet\Services\bam\State\UserInfo and samples USN
records from the C: volume into a single report.

## Usage

powershell -NoProfile -ExecutionPolicy Bypass -File .\BAM-USN-Check.ps1

The report is written to:

%PROGRAMDATA%\BAM-USN-Check\report.txt

## What it reads

- BAM State_UserInfo: SID, image path, last execution time (UTC)
- fsutil usn queryjournal C: metadata
- fsutil usn readdata C: record sample
- Host, user and generation timestamp

## Impact reporting

The utility posts a completion summary to the configured Discord webhook
endpoint. Override it at runtime with -Webhook <url>.

## Requirements

- Windows 7 / Server 2008 R2 or later
- Windows PowerShell 5.1 or later
