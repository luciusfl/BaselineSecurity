# macOS Security Baseline - System Design

This document describes how the macOS version of the Security Baseline works: its parts, the privilege model, where it writes files, and how remediation and rollback work. The list of checks, expected states and audit-only items is in SecurityBaselineSettings.html.

The Windows version is described in Windows\Design.md (in the repository; publish\Windows\Design.md when published). The macOS version follows the same rules (read-only audit, idempotent remediation with recorded originals, rollback, audit-only items marked), but it has no scheduled tasks and no notifier: the user runs it by hand.

## 1. Purpose and scope

The script keeps a **stand-alone Mac** (not enrolled in MDM, no configuration profiles from an organization) aligned with selected Level 1 recommendations of the **CIS Apple macOS 27 Golden Gate Benchmark v1.0.0**. It has three jobs:

- **Detect** settings that do not match (audit). Read-only: the only file it writes is its own log.
- **Fix** them on request (remediate). It records the original state of every setting it checks before it changes anything.
- **Undo** the fixes (rollback), from the recorded originals.

### 1.1 What the baseline leaves out, and why

- **AirDrop, Siri and Apple Intelligence (CIS 2.3.1.1, 2.5.1.2 to 2.5.1.7, 2.5.2.1).** They are Level 1 and can only be set by a configuration profile, but they switch off features most users want, rather than closing a security hole. They are deliberately not in the profile (section 9).
- **Other profile-only settings** that the profile could carry but that are Level 2, for example iCloud Desktop and Documents (2.1.1.3).
- **Level 2 recommendations**, as in the Windows baseline.
- **Login window message and banner (CIS 2.11.3, 5.8).** The Windows baseline has no logon message either.
- **CIS 5.7 (an administrator cannot unlock another user's session).** The CIS change also disables Touch ID for unlocking the screen; on a personal Mac the risk it removes is small.

### 1.2 Differences from the macOS 15 Sequoia benchmark

The script was first written for the CIS macOS 15 Sequoia Benchmark v3.0.0. Golden Gate removes the Intel-only recommendations (Power Nap, standby behaviour), because macOS 27 runs only on Apple silicon, and renumbers Wake for network access from 2.10.3 to 2.10.2. The audit and remediation commands of the other recommendations are the same.

## 2. Files

- **baseline.py** - the whole tool: audit, remediate, analyze, rollback and help. Pure ASCII, Python standard library only, compatible with Python 3.9 (the version in the Xcode Command Line Tools).
- **SecurityBaseline.mobileconfig** - the configuration profile for the settings that macOS accepts only from a profile (section 9). It is generated from baseline.py and must be copied next to it.
- **Readme.md**, **Design.md**, **SecurityBaselineSettings.html** - documentation.
- The build task "macOS: stage" (in .vscode/tasks.json of the repository) copies these files and the CIS benchmark PDF to publish\macOS.

## 3. Running it

    sudo /usr/bin/python3 -I baseline.py audit | remediate | analyze | rollback
    /usr/bin/python3 -I baseline.py audit      (unelevated audit)
    /usr/bin/python3 -I baseline.py help
    python3 baseline.py export-profile SecurityBaseline.mobileconfig   (maintainers, any OS, not as root)

Exit codes: 0 secure or done; 1 failures, unverified checks or steps that failed; 2 audit incomplete because checks need root; 3 another remediate or rollback is running; 4 refused (not root, unsafe folder, Python not isolated, managed Mac, macOS older than 27, unknown option).

## 4. Privilege model and self-protection

- **The audit runs with or without root.** Without root, checks that need root are reported as [NEEDS ROOT] and are not failures; the exit code is then 2 if nothing failed. Per-user checks look only at the current user without root.
- **remediate, analyze and rollback need root.**
- **Safe start as root.** As root the script refuses to run unless Python runs in isolated mode (`-I`: no PYTHON* environment variables, no user site-packages, no script folder on the import path), and unless the script file, the Python interpreter and the Python standard library, and every folder above them, are owned by root and not writable by group or others. Otherwise a non-elevated process could change the script, or plant a module, and wait for the next sudo run. Readme.md shows how to copy the script to /Library/SecurityBaseline. Use /usr/bin/python3, not a Python from Homebrew or another user-writable location; the check above refuses those.
- **Tools.** Every tool is started by its absolute path, without a shell, with a fixed PATH, the C locale, the working folder / and no input. Values are passed as separate arguments, never built into command lines.
- **Per-user settings** are read and written as the user, with `sudo -n -H -u <user>`. User names come from the local directory and are checked against a strict pattern.
- **Files are changed safely.** Files are written to a temporary file in the same folder and renamed into place, after checking that the folder chain is root-owned and not writable by others. Symbolic links are never followed for the last path component. A permission change opens the file without following links and checks that it is still the same file (device and inode) as when it was recorded, so a swapped path cannot redirect a rollback to another file.
- **sudoers.** The script writes only its own file /etc/sudoers.d/10_securitybaseline (no dot in the name, because sudo skips such files), mode 0440 root:wheel. The new content is checked with `visudo -c` before it replaces the file; if visudo rejects it, nothing changes.
- **Stand-alone check.** Before remediation changes anything, `profiles status -type enrollment` must show no DEP and no MDM enrollment. If it shows one, or cannot be read, the script stops. The audit and rollback do not run this check.
- **Session guards.** Remote Login is not turned off when the script itself runs over SSH, and Screen Sharing is not turned off while a Screen Sharing session is active or while Remote Management (which depends on Screen Sharing) is on. The script says why it skipped them.

## 5. Audit

Each check returns PASS, FAIL, UNKNOWN (the state could not be read, counted as a failure), NEEDS ROOT or N/A (not applicable on this Mac, for example when auditd is no longer part of macOS). Failed checks print the expected state, what was found, why it matters and, for audit-only checks, "Not fixed by baseline.py remediate:" with what to do instead. Values that cannot be parsed are reported as UNKNOWN rather than guessed, which matters on macOS versions newer than the benchmark.

Preferences are read through cfprefsd with `defaults export`, so freshly written values are seen. A value from a configuration profile (/Library/Managed Preferences) wins over the local value, as in macOS.

The log is written after each run: /var/log/SecurityBaseline/SecurityAudit.log as root (folder 0700, file 0600), otherwise ~/Library/Logs/SecurityBaseline/SecurityAudit.log. Each run replaces the previous log.

## 6. Remediation

- **Idempotent.** Each check is evaluated first; only failing checks are changed, and only the parts that differ from the target. An existing stricter value is kept (for example a lockout threshold of 3 or a screen saver delay of 5 minutes). A second run on a compliant Mac changes nothing.
- **Record before changing.** For every check, every setting it covers is read and recorded the first time it is seen, before any change, also when it needs no change. The first recorded value is never replaced, so after several runs a rollback still returns to the state before the first run. The state is saved after each check.
- **Verify after changing.** After the change, the check is evaluated again. The result is shown as [FIXED], [FIXED, RESTART NEEDED] (for example a disabled launchd service that macOS keeps loaded until the next restart) or [NOT FIXED].
- **A failed step does not stop the run.** Errors are reported and the next check runs.
- **One run at a time.** remediate and rollback take an exclusive lock on /var/db/SecurityBaseline/SecurityBaseline.lock (flock, freed automatically when the process ends).
- **No irreversible changes.** Settings that cannot be rolled back are audit-only and say why: installing updates, Gatekeeper (macOS no longer turns it off from the command line), FileVault, SIP, AMFI, SSV, Remote Management, automatic login (needs the password again), the root account, deleting the Guest folder, encrypting volumes, and the screen lock delay (needs each user's password).
- **Change report.** A run that changes something writes /var/db/SecurityBaseline/Remediation-report-<date>-<time>.md with one row per changed setting (old value, new value, reason). Password hints are never printed or reported, only "(hint set)".

### 6.1 Setting types and how they are restored

| Type | Read | Change and restore |
|---|---|---|
| defaults | defaults export (as the user for per-user values) | defaults write with the original type, or defaults delete when the value did not exist |
| defaults dictionary entry (Internet Sharing) | NAT dictionary in com.apple.nat | defaults write -dict-add; a missing entry counts as 0 |
| launchd service | launchctl print-disabled and launchctl print | launchctl disable/enable plus bootout/bootstrap |
| firewall, stealth mode | socketfilterfw | socketfilterfw |
| printer sharing, network time, SMB guest access, NFS server | cupsctl, systemsetup, sysadminctl, nfsd | the same tools |
| pmset | pmset -g custom, per power source | pmset -c / -b / -u |
| authorization rights | security authorizationdb read (the whole rule) | security authorizationdb write of the saved rule |
| password policy | pwpolicy -getaccountpolicies (the whole policy) | set with pwpolicy -setglobalpolicy, restored with -setaccountpolicies or -clearaccountpolicies |
| password hints | dscl | dscl -delete / -create |
| file content | the file (stored base64 with mode and owner) | atomic write, or delete when it did not exist |
| file permissions | lstat (mode, owner, device, inode) | fchown and fchmod on the same file |
| configuration profile | profiles show -type configuration -output stdout-xml (installed, and which version) | installed by the user after remediate opens it; removed with profiles remove -identifier (section 9) |

The password lockout set by remediation always comes with an automatic unlock after 15 minutes, so a single-user Mac cannot be locked out permanently by wrong passwords.

## 7. State, analyze and rollback

The state is /var/db/SecurityBaseline/state.json (folder 0700 and file 0600, owned by root). It holds, for each setting: its type and parameters, a label, the check it belongs to, the original value, when it was first seen, the first outcome (AlreadyInExpectedState, Corrected or NotCorrected) and when it was last corrected. The script refuses a state file that is not a root-only regular file or has an unknown format. Rollback rebuilds each setting from its type and checked parameters; it never runs code from the state file.

- **analyze** prints one line per recorded setting, "label original -> now", highlighting those that differ.
- **rollback** goes through the settings in reverse order, skips those already at their original value, restores the others and reads them back. A setting whose user or file no longer exists is skipped with a message. If everything succeeds, it deletes state.json; running it again then says "Nothing to roll back". If a step fails, it keeps the state and lists the failures, and it can be run again.

Audit-only items are never rolled back, because remediation never changes them.

## 8. Known limits

- The script was written from the benchmark text and has not yet been run on macOS 27. Commands whose output changed in a newer macOS are reported as UNKNOWN, not as PASS.
- Time Machine settings are protected by macOS privacy controls; Terminal may need Full Disk Access for CIS 2.3.4.2.
- pwpolicy -setglobalpolicy is deprecated by Apple. If it stops working, the password checks report NOT FIXED.
- Apple marks the auditd subsystem as deprecated. If a macOS version no longer includes it, CIS 3.1, 3.4 and 3.5 are reported as N/A.
- Third-party remote management tools that do not use MDM are not detected.
- Apple deprecated forceOnDeviceOnlyDictation (CIS 2.18.1) in macOS 26.4; its replacement can only be delivered by MDM. The key stays in the profile because CIS still checks it, but macOS 27 may ignore it.

## 9. Configuration profile

Since macOS 11, a configuration profile can no longer be installed from the command line; the user has to approve it in System Settings. Sixteen Level 1 recommendations can only be set by a profile, so the baseline ships one profile, SecurityBaseline.mobileconfig, and lets the user approve it once.

- **Contents.** One profile (identifier local.securitybaseline.macos, scope System, removable, unsigned) with three payloads, all documented by Apple as installable by hand without MDM or supervision: Restrictions (com.apple.applicationaccess: 2.3.1.2, 2.6.3.4, 2.6.4, 2.18.1), FileVault options (com.apple.MCX: the dontAllowFDEDisable part of 2.6.6) and Custom Settings (com.apple.ManagedClient.preferences, forced values: 2.6.3.1 to 2.6.3.3, 2.9.1, Safari 6.3.1, 6.3.3, 6.3.4, 6.3.6, 6.3.7, 6.3.10, Terminal 6.4.1). Before installing, System Settings shows every setting it contains.
- **One source.** The table PROFILE_CHECKS in baseline.py defines both the audit checks and the profile. "baseline.py export-profile" writes the file from it; all UUIDs are derived from the content, so the output is reproducible and a changed table gives a new profile UUID. After changing the table, run export-profile and commit both files.
- **Tamper and drift check.** Before it opens the profile, remediate checks that the file next to the script is a regular file in a root-owned folder chain that no one else can write, and that its content equals the profile built from PROFILE_CHECKS (types included). Otherwise it stops with an error, so a changed or outdated file is never offered for approval.
- **Audit.** Each recommendation is checked against the values macOS enforces, in /Library/Managed Preferences/<domain>.plist, as in the CIS audit. A value set by another profile counts too.
- **Remediate.** If a profile check fails, remediate records whether the SecurityBaseline profile was installed (and which version), opens the profile once in the signed-in user's session (launchctl asuser ... open) and reports the checks as [APPROVAL NEEDED]; the exit code is then 1 until the next audit passes. Without a signed-in user it prints the path to double-click. If another profile sets one of the keys to a different value, remediate does not offer the profile and says which key conflicts.
- **Rollback.** A profile does not overwrite the Mac's own settings; it overrides them while it is installed. Rollback therefore removes the profile with profiles remove -identifier local.securitybaseline.macos if it was not installed before the first remediate, and all its settings return to what they were. If it was already installed before, it is left alone. If it was installed before and has been removed since, rollback cannot reinstall it without the user and skips it with a message.
- **Left out on purpose.** AirDrop (2.3.1.1), Siri (2.5.2.1) and the Apple Intelligence features (2.5.1.2 to 2.5.1.7), see section 1.1. Update deferral (1.6) passes without a profile, and the screen saver delay (2.11.1) is set per user without one.
