# Project Sentinel

Project Sentinel is an intelligent Windows system monitoring, cybersecurity, diagnostics, and maintenance platform. It combines real-time performance monitoring, application behavior analysis, vulnerability detection, and safe storage cleanup into one unified desktop application.

## Install

You need Windows 10 or 11, 64-bit. You do not need to type any commands.

### Download (recommended)

1. Download **Project-Sentinel-Setup.exe** from the [latest release](https://github.com/abdallanicholas-bot/PROJECT-SENTINEL/releases/latest).
2. Open it and follow the steps. It needs no administrator rights and no other tools.
3. Open **Project Sentinel** from the Start menu.

The program is not signed yet, so Windows may show "Windows protected your PC". If you downloaded it from the page above and want to continue, choose **More info**, then **Run anyway**.

To remove it, open Windows Settings, then **Installed apps**.

If the release page is empty, no version has been published yet. Use the way below.

### From the source code

1. On the GitHub page, choose **Code**, then **Download ZIP**.
2. Right-click the ZIP file and choose **Extract All**.
3. In the extracted folder, open **Install Project Sentinel**.

Setup checks which tools are missing (Node.js, Rust and the WinLibs GCC compiler), asks once, and installs them for you. Then it builds Sentinel and opens the installer. This needs an internet connection and several minutes, and Windows may ask for permission to install Node.js.

What is finished and what is not is in [DEVELOPMENT_STATUS.md](DEVELOPMENT_STATUS.md).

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
