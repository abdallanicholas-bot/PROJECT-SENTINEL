# Development status

Last updated: 31 December 2026

## Finished and tested

| Part | Verified by |
| --- | --- |
| Collectors: system, processes, connections, startup, services, signatures, software, drives | Unit tests, and a 35-second run on a real Windows 11 computer in which all 15 sources reported success |
| Database, retention, settings validation | Unit and integration tests |
| Performance, behavior, vulnerability, risk and correlation engines | Unit and integration tests |
| Cleanup, quarantine, restore, scan, forecast | Tests in temporary folders only. No cleanup has been run on real user files |
| Reports as HTML, JSON and PDF | Integration tests |
| Interface with its ten sections, both themes, 760 px to 1320 px wide | Unit tests and browser tests against a scripted backend |
| Helpers that open Explorer, Windows settings and web pages | Input checks tested. The Windows calls themselves compile but have not been tried |

## Not finished

| Part | State |
| --- | --- |
| Desktop shell (`src-tauri/src/main.rs`) | A stub. It has to connect the interface to the engine and add the notification area icon, Windows notifications and the start-up of monitoring |
| Installer and portable build | Configured in `src-tauri/tauri.conf.json`, never built |
| Tests against the packaged application | Not written. `npm run test:app` finds no tests |

Until the shell exists, the interface and the engine have not run together. The fields of the live engine output were compared with the data the interface tests use, and they match.

## Known limits

- Without administrator rights, Windows hides the path and details of some system processes.
- Data volume per connection or per process is not available. The I/O figure of a process counts files, network and devices together.
- Connections are read at intervals, so very short ones can be missed.
- Access to browser secrets is detected by checking at intervals which programs have the files open. Brief access can be missed.
- Scheduled tasks are not listed among the startup entries.
- Vulnerabilities are matched for a curated list of products. The rest are shown as not covered. Matching by name alone is optional and labelled as low confidence.
- Support end dates are known for a short built-in list of products and can become outdated between releases.
- PDF reports need Microsoft Edge.
