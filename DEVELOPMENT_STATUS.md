# Development status

Last updated: 31 December 2026. Version 1.3.0. [FEATURES.md](FEATURES.md) lists every feature and how far it goes.

## Finished

| Part | Verified by |
| --- | --- |
| Collectors: system, processes, connections, startup, services, signatures, software, drives | Unit tests, and runs on a real Windows 11 computer in which all sources reported success |
| Database, retention, settings validation | Unit and integration tests |
| Performance, behavior, vulnerability, risk and correlation engines | Unit and integration tests |
| Vulnerability matching | 95 known answers checked against real records with `npm run accuracy` |
| Check for new versions | Unit, integration and interface tests, and one real request to GitHub |
| Cleanup, quarantine, restore, scan, forecast | Tests in temporary folders only |
| Actions: preview, confirmation, second check, verification, history, undo | 21 integration tests with a mock of Windows, and unit tests |
| Ending and closing processes, startup switches | Tests with real processes started by the test and with test keys in the registry |
| Firewall rules: create, switch, remove | A test with a real rule, on GitHub's test computer only |
| Recognising Sentinel itself | 11 tests, including programs that only carry its name |
| System Health, snapshots, rules, known attacks | Unit tests, and read-only runs on a real Windows 11 computer |
| Interface with its 16 sections and both themes, 760 px to 1320 px wide | Unit tests and browser tests |
| Installer and uninstaller | Installed silently in a test folder, started, and uninstalled without leftovers |
| Setup from the source code | Run on a GitHub test computer without Node.js, Rust and GCC: it installed all three, built the program, and the installed program passed its tests |
| Packaged program | Tests that start the portable version: all sections, live data, reports as HTML, JSON and PDF, refused unsafe requests, settings after a restart |
| Linux and Mac: readers, process actions, downloads | Unit and integration tests on GitHub's Ubuntu 22.04 and macOS computers, and a start of the installed .deb, the AppImage and the Mac program |

In a 40-second measurement with the Overview open, the program used about 0.3% CPU and 230 MB of private memory, most of it for the WebView2 window.

## Built but not tried

- **Linux and Mac by hand.** Nobody has used Sentinel on a real desktop there. Tray icon, notifications, showing a file in its folder and opening settings pages were not tried. Fedora, Arch, Flatpak and Snap are supported by the code, but only their output formats were tested. The Mac program was started on an Apple processor, not on an Intel one.
- **Updating and uninstalling software.** The requests, checks and results are tested with a mock. No real program was updated or removed.
- **Scheduled tasks, services and entries for all users.** Reading was tried on a real computer. Switching was tested only with a mock, because it changes a real setup.
- **The administrator prompt.** The elevated copy is tested without the prompt. Nobody has clicked through it yet.
- **Cleanup on real files.** The packaged program has only listed suggestions.
- **Windows integration.** Notification area icon, Windows notifications, a second start, "Open install location", "Properties" and the links to Windows settings. Their input checks are tested, the actions were not tried by hand.
- **Long use.** The longest run was about a minute. A simulation of 7 days shows only how the database grows, so forecasts, memory leak detection and retention have only been tested with synthetic data.
- **Other computers.** Only one Windows 11 computer and the test computers of GitHub were used.

## Known limits

- NVD publishes many recent records without naming the affected products. Sentinel cannot find those. Three of the known answers in `tests/accuracy/cases.txt` are such gaps.
- Some vulnerability records give dates instead of version numbers. They cannot be compared with the installed version, so Sentinel shows them as unclear.
- The first start waits for WebView2 to create its window: 6 to 11 seconds on the test computers of GitHub. Once, the window was still blank after 40 seconds. The cause is not known, and it did not happen again in 16 measured starts.
- Without administrator rights, Windows hides the path, publisher and details of some system processes. Their CPU, memory and I/O are shown.
- Data volume per connection or per process is not available. The I/O figure of a process counts files, network and devices together.
- Connections are read at intervals, so very short ones can be missed.
- Access to browser secrets is detected by checking at intervals which programs have the files open. Brief access can be missed.
- Firewall rules of Store apps are shown by their package name if Windows does not know their title.
- The program is not signed, so Windows names the publisher as unknown when it asks for administrator rights.
- Vulnerabilities are matched for a curated list of products, which can be a small part of what is installed: a few of the 344 programs on the test computer. The rest are shown as not covered. Matching by name alone is optional and labelled as low confidence.
- Support end dates are known for a short built-in list of products and can become outdated between releases.
- PDF reports need Microsoft Edge on Windows.
- Once, the test of the installed Windows program failed on GitHub without saying why. The same program passed before and after. The job now reports the reason if it happens again.
- What Sentinel does not do on Linux and Mac is listed in [FEATURES.md](FEATURES.md#linux-and-mac).
- The Mac program is not signed by a developer known to Apple, so macOS refuses the first start until you allow it.
