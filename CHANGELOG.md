# Changelog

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
