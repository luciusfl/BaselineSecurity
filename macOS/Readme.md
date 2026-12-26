# macOS Security Configuration Baseline

## Overview

baseline.py checks a stand-alone Mac against the baseline in SecurityBaselineSettings.html (selected Level 1 recommendations of the CIS Apple macOS 27 Golden Gate Benchmark v1.0.0). It can fix the settings that do not match and undo those fixes. Settings that macOS accepts only from a configuration profile come in SecurityBaseline.mobileconfig, which remediate opens for you to approve. It has no scheduled tasks and no notifications; run it by hand. For details see Design.md.

## Prerequisites

- macOS 27 or later (the audit also runs on older versions; remediation refuses to).
- Python 3 from the Xcode Command Line Tools (`/usr/bin/python3`). If it is missing, macOS offers to install the tools the first time you run `/usr/bin/python3`.
- A stand-alone Mac, not enrolled in MDM. Remediation stops on a managed Mac.
- An administrator account for sudo.

Keep the script and the profile in a folder that only root can change, because the script runs as root. The script refuses to run as root from anywhere else:

    sudo mkdir -p /Library/SecurityBaseline
    sudo cp baseline.py SecurityBaseline.mobileconfig /Library/SecurityBaseline/
    sudo chown -R root:wheel /Library/SecurityBaseline
    sudo chmod -R go-w /Library/SecurityBaseline
    cd /Library/SecurityBaseline

## Use (recommended order)

1. **Audit:** `sudo /usr/bin/python3 -I baseline.py audit`. Changes nothing. Failures marked "Not fixed by baseline.py remediate" must be fixed by hand as described. Without sudo, the checks that need root are skipped.
2. **Remediate:** `sudo /usr/bin/python3 -I baseline.py remediate`. Fixes what does not match, prints a report path, and lists restart or sign-out notes. Note: afterwards sudo asks for the password every time, and the password policy (15 characters, 24 remembered, 365 days) applies at the next password change.
3. **Approve the profile:** remediate opens SecurityBaseline.mobileconfig (or double-click it). Approve "Security Baseline (CIS macOS 27)" in System Settings > General > Device Management. macOS allows no script to do this step.
4. **Verify:** run the audit again until it says "Computer is secure", or until only the hand-fixed items you have reviewed remain.

The audit log is /var/log/SecurityBaseline/SecurityAudit.log (with sudo) or ~/Library/Logs/SecurityBaseline/SecurityAudit.log.

## Undo remediations

`sudo /usr/bin/python3 -I baseline.py analyze` lists every saved setting as original -> now. `sudo /usr/bin/python3 -I baseline.py rollback` restores the original values, removes the profile (unless it was already installed before the first remediate), and then deletes the saved state in /var/db/SecurityBaseline. You can also remove the profile yourself in System Settings > General > Device Management. `baseline.py help` shows all options and exit codes.
