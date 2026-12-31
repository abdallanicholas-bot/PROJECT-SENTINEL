# Project Sentinel

Project Sentinel is an intelligent Windows system monitoring, cybersecurity, diagnostics, and maintenance platform. It combines real-time performance monitoring, application behavior analysis, vulnerability detection, and safe storage cleanup into one unified desktop application.

## Install

Build the installer or the portable version as described in [CONTRIBUTING.md](CONTRIBUTING.md), then either

- run `Project Sentinel_1.0.0_x64-setup.exe`, which installs for the current user without administrator rights, or
- unpack `Project Sentinel 1.0.0 portable.zip` and start `Project Sentinel.exe`. Keep `WebView2Loader.dll` next to it.

The program is not signed, so Windows SmartScreen may warn about it. It needs Windows 10 or 11 and the Microsoft Edge WebView2 runtime, which Windows 11 includes. What is finished and what is not is in [DEVELOPMENT_STATUS.md](DEVELOPMENT_STATUS.md).

## What it does

| Section | Contents |
| --- | --- |
| Overview | Health, current resources, recommendations, storage and recent events. Cards can be hidden and reordered. |
| Performance | CPU, memory, commit charge, disk, network and GPU over time, cores, bottlenecks and the programs behind them. |
| Processes | Search, filters, sorting, tree view, and each process's file, signature, family, connections and history. |
| Application Security | Installed applications, startup entries, observed behavior and a plain-language profile per application. |
| Network Activity | Which process connects where, with protocol, state and times. |
| Software & Vulnerabilities | Versions, updates from Windows Package Manager, and matching records from the National Vulnerability Database (NVD). |
| Storage & Cleanup | What uses the space, forecasts, and cleanup with preview, confirmation, quarantine and restore. |
| Investigations | Related findings grouped with a timeline, evidence, confidence and next steps. |
| Reports | HTML, PDF and JSON. |
| Settings | Privacy, notifications, intervals, limits, data retention and how scores are calculated. |

## Principles

- **Local.** No telemetry and no account. Online lookups are off until you turn them on, and then run only when you press their button.
- **Nothing changes without you.** Sentinel does not end processes, change startup entries, install updates or delete anything on its own.
- **Honest.** Findings say whether they were observed or inferred and how certain they are. Software that was not checked is never shown as safe.
- **No administrator rights.** Some details are therefore not visible. The interface says so where it matters.

## Try the engine

This runs the real collectors for 40 seconds and prints what they found. It changes nothing on the computer except for writing its database to the folder you name.

```powershell
cargo run -p sentinel-core --example live -- "$env:TEMP\sentinel-live"
```

The output contains your process names and connections. Look through it before you share it.

## Development

See [CONTRIBUTING.md](CONTRIBUTING.md) for the setup, [ARCHITECTURE.md](ARCHITECTURE.md) for the structure, [TESTING.md](TESTING.md) for the tests and [SECURITY.md](SECURITY.md) for the safety model.

This product uses data from the NVD API but is not endorsed or certified by the NVD. Licensed under the [MIT License](LICENSE).
