# Security Configuration Baseline

Audit, remediation and rollback of a security baseline based on the CIS benchmarks, for stand-alone PCs that are not managed by a company.

- **Windows** - Windows 11 (CIS Microsoft Windows 11 Stand-alone Benchmark v5.0.0), with an hourly audit and a notification when a setting drifts. See Windows\Readme.md.
- **macOS** - macOS 27 Golden Gate (CIS Apple macOS 27 Golden Gate Benchmark v1.0.0), audit, remediation and rollback only. See macOS\Readme.md.

The VS Code default build task "Publish Windows and macOS" copies the deployable files to publish\Windows and publish\macOS.
