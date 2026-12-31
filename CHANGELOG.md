# Changelog

## 1.3.0 (31 December 2026)

### Added

- **Sentinel for Linux and Mac**, as a .deb package, an AppImage and a disk image for Macs with Apple and Intel processors. It reads performance, processes, connections, software, startup programs, services, drives, protection and crashes from the system itself.
- On both, you can close programs, clean caches and logs of known programs, compare snapshots and save reports.

### Not on Linux and Mac

- Sentinel does not switch startup programs and services, change the firewall, or update and remove software there. Those controls are not shown.
- Packages of a Linux distribution are not matched with vulnerabilities, because distributions repair them without changing the version number.
- There are no PDF reports.

### Changed

- Nothing for Windows, except that texts name the system you use.

## 1.2.0 (31 December 2026)

Sentinel can now act on what it finds. Every change is previewed, confirmed, checked afterwards and recorded.

### Added

- **Action Center** with filters, actions that fit each finding, the history of all changes and undo where it is possible.
- **Processes** can be asked to close or be forced to end, and are also shown by application.
- **Startup Manager** for programs, scheduled tasks and services, with switches and a history of changes.
- **Software Management** updates and removes programs with Windows Package Manager.
- **Firewall Management** shows the rules of Windows Firewall and can block a program or an address.
- **System Health** with a score that lists every lost point, hardware, drives, protection, and crashes from the Windows event log.
- **System Snapshots** record how the computer is set up and show what changed.
- **Maintenance rules** that notify you about low space, updates, repeated crashes and more.
- CISA's list of known attacks, and a view of which software is covered by vulnerability data.
- Investigations show your own actions and the times when nothing was recorded.
- Settings lists Sentinel's own parts, all places it contacts, and a diagnostic file you can read before saving.

### Changed

- The health score is calculated in a new way, so it can differ from earlier versions.
- Software and vulnerabilities are now separate sections, and startup entries moved to the Startup Manager.
- Findings can be acknowledged, investigated or marked as resolved.

### Fixed

- Sentinel reported its own processes, helpers and files as unusual.

Your settings and history are kept.

## 1.1.0 (31 December 2026)

### Added

- Sentinel can tell you when a new version is available. It asks first, then looks for the newest version number once a day. It never downloads or installs an update by itself.
- Settings has a section for Sentinel's own updates, with a button that checks right away.
- `npm run accuracy` compares the vulnerability matching with known answers, using real records.

### Fixed

- Known vulnerabilities in old versions of Brave, Python, OpenVPN and AnyDesk were missed, because these programs register their version differently from the published records.
- Records filed under a second name of Git, Zoom, Docker Desktop, Foxit PDF Reader, Brave and Opera were missed, as were records that name only single versions.
- Go was not recognised with certainty, and a fix in a newer Python, Go or Node.js line was reported as missing in an older one.
- Records that do not say which versions are fixed no longer cause a recommendation. They stay visible in the software's details.
- Steam, OBS Studio, HandBrake, Slack, Vivaldi and CMake are now shown as not covered. There are no usable records for them, so a check without results said more than was known.

Vulnerability checks made with earlier versions count as not checked, so check again after updating.

## 1.0.1 (31 December 2026)

### Fixed

- Vulnerability records that give dates instead of version numbers, such as those for Steam, were reported as matches. Sentinel now says that they could not be compared.
- Microsoft Edge was reported as outdated because Windows keeps an old Store entry that only registers it. Sentinel now uses the installed program's version.

## 1.0.0 (31 December 2026)

### Setup

- `Install Project Sentinel.cmd` installs missing tools, builds Sentinel and starts its installer without typed commands.
- GitHub builds and tests the installer, and publishes it for each version tag.

### Added

- Monitoring engine for performance, processes, connections, startup entries, software and drives.
- Findings with evidence, confidence and a score that shows its parts, grouped into investigations.
- Vulnerability matching with the National Vulnerability Database and update checks with Windows Package Manager.
- Storage scan, forecast, and cleanup with preview, confirmation, quarantine and restore.
- Reports as HTML, PDF and JSON.
- Interface with ten sections, dark and light themes and a notification center.
- `live` example that runs the engine and prints its results.
- Desktop program with notification area icon and Windows notifications, installer and portable version.
