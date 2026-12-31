# Development status

Last updated: 31 December 2026. Version 1.1.0.

## Finished

| Part | Verified by |
| --- | --- |
| Collectors: system, processes, connections, startup, services, signatures, software, drives | Unit tests, and runs on a real Windows 11 computer in which all sources reported success |
| Database, retention, settings validation | Unit and integration tests |
| Performance, behavior, vulnerability, risk and correlation engines | Unit and integration tests |
| Vulnerability matching | 95 known answers checked against real records with `npm run accuracy` |
| Check for new versions | Unit, integration and interface tests, and one real request to GitHub |
| Cleanup, quarantine, restore, scan, forecast | Tests in temporary folders only |
| Interface with its ten sections and both themes, 760 px to 1320 px wide | Unit tests and browser tests |
| Installer and uninstaller | Installed silently in a test folder, started, and uninstalled without leftovers |
| Setup from the source code | Run on a GitHub test computer without Node.js, Rust and GCC: it installed all three, built the program, and the installed program passed its tests |
| Packaged program | Tests that start the portable version: all sections, live data, reports as HTML, JSON and PDF, refused unsafe requests, settings after a restart |

In a 40-second measurement with the Overview open, the program used about 0.3% CPU and 230 MB of private memory, most of it for the WebView2 window.

## Built but not tried

- **Cleanup on real files.** The packaged program has only listed suggestions.
- **Windows integration.** Notification area icon, Windows notifications, a second start, "Open install location", "Properties" and the links to Windows settings. Their input checks are tested, the actions were not tried by hand.
- **Long use.** The longest run was about a minute, so forecasts, memory leak detection and retention have only been tested with synthetic data.
- **Other computers.** Only one Windows 11 computer and the Windows test computers of GitHub were used.

## Known limits

- NVD publishes many recent records without naming the affected products. Sentinel cannot find those. Three of the known answers in `tests/accuracy/cases.txt` are such gaps.
- Some vulnerability records give dates instead of version numbers. They cannot be compared with the installed version, so Sentinel shows them as unclear.
- The first start waits for WebView2 to create its window: 6 to 11 seconds on the test computers of GitHub. Once, the window was still blank after 40 seconds. The cause is not known, and it did not happen again in 16 measured starts.
- Without administrator rights, Windows hides the path, publisher and details of some system processes. Their CPU, memory and I/O are shown.
- Data volume per connection or per process is not available. The I/O figure of a process counts files, network and devices together.
- Connections are read at intervals, so very short ones can be missed.
- Access to browser secrets is detected by checking at intervals which programs have the files open. Brief access can be missed.
- Scheduled tasks are not listed among the startup entries.
- Vulnerabilities are matched for a curated list of products, which can be a small part of what is installed: a few of the 344 programs on the test computer. The rest are shown as not covered. Matching by name alone is optional and labelled as low confidence.
- Support end dates are known for a short built-in list of products and can become outdated between releases.
- PDF reports need Microsoft Edge.
