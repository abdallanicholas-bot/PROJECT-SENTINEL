# Project Sentinel

Project Sentinel is an intelligent system monitoring, cybersecurity, diagnostics, and maintenance platform for Windows, Linux and Mac. It shows what your computer is doing, explains what is worth your attention, and lets you act on it in one place, with a preview before every change.

## Install

You do not need to type any commands. All downloads are on the page of the [latest release](https://github.com/abdallanicholas-bot/PROJECT-SENTINEL/releases/latest).

| Your computer | Download |
| --- | --- |
| Windows 10 or 11, 64-bit | Project-Sentinel-Setup.exe |
| Mac with macOS 12 or newer, Apple or Intel processor | Project-Sentinel-Mac.dmg |
| Ubuntu 22.04, Debian 12, Mint 21 or newer, 64-bit Intel or AMD | Project-Sentinel-Linux.deb |
| Other Linux systems of the same age | Project-Sentinel-Linux.AppImage |

### Windows

1. Download **Project-Sentinel-Setup.exe**.
2. Open it and follow the steps. It needs no administrator rights and no other tools.
3. Open **Project Sentinel** from the Start menu.

The program is not signed yet, so Windows may show "Windows protected your PC". If you downloaded it from the page above and want to continue, choose **More info**, then **Run anyway**.

To remove it, open Windows Settings, then **Installed apps**.

### Mac

1. Download **Project-Sentinel-Mac.dmg** and open it.
2. Drag **Project Sentinel** to **Applications**, and open it from there.

The program is not signed by a developer known to Apple, so macOS refuses to open it the first time. If you downloaded it from the page above and want to continue, open **System Settings**, **Privacy & Security**, and choose **Open Anyway** next to its name.

To remove it, move it from **Applications** to the Trash.

### Linux

- **.deb:** open the file with your software installer. Remove it there again.
- **AppImage:** in the properties of the file, allow it to run as a program. Then open it. To remove it, delete the file.

### From the source code on Windows

1. On the GitHub page, choose **Code**, then **Download ZIP**.
2. Right-click the ZIP file and choose **Extract All**.
3. In the extracted folder, open **Install Project Sentinel**.

Setup checks which tools are missing (Node.js, Rust and the WinLibs GCC compiler), asks once, and installs them for you. Then it builds Sentinel and opens the installer. This needs an internet connection and several minutes, and Windows may ask for permission to install Node.js.

On Linux and Mac, see [CONTRIBUTING.md](CONTRIBUTING.md).

## Differences between the systems

Sentinel shows the same information on every system, but it changes less on Linux and Mac.

| | Windows | Linux | Mac |
| --- | --- | --- | --- |
| Performance, processes, health, investigations, snapshots, storage scan | Yes | Yes | Yes |
| Close or end your own programs | Yes | Yes | Yes |
| Clean caches and logs of known programs, with quarantine | Yes | Yes | Yes |
| Connections | All | All, but the program is named only for your own | Those of your own programs |
| Startup programs and services | Show and switch | Show | Show |
| Software updates | Show and install | Show, with apt | Show, with Homebrew |
| Uninstall software | Yes | No | No |
| Firewall section | Yes | No | No |
| Vulnerabilities | Yes | Not for packages of the distribution | Yes |
| Digital signatures | Yes | No, Linux programs have none | Yes |
| PDF reports | Yes | No | No |

What works, and how far, is in [FEATURES.md](FEATURES.md). What was tested is in [DEVELOPMENT_STATUS.md](DEVELOPMENT_STATUS.md).

## What it does

| Section | Contents |
| --- | --- |
| Overview | Health, current resources, recommendations, storage and recent events. Cards can be hidden and reordered. |
| Action Center | Findings with filters and the actions that fit them, the history of everything changed, and maintenance rules. |
| Performance | CPU, memory, commit charge, disk, network and GPU over time, cores, bottlenecks and the programs behind them. |
| Processes | Search, filters, tree and application view, each process's file, signature, family and history. Close or end a process. |
| System Health | A score that lists every lost point, hardware, drives, protection, and crashes that the system recorded. |
| Application Security | Installed applications, observed behavior and a plain-language profile per application. |
| Network Activity | Which process connects where, with protocol, state, times and first contact. |
| Firewall Management | Windows only. The rules of Windows Firewall. Block a program or address, and take it back. |
| Vulnerabilities | Records of the National Vulnerability Database (NVD) and CISA's list of known attacks that match your versions, and what is not covered. |
| Startup Manager | Programs, scheduled tasks and services that start by themselves, with a history, and with switches on Windows. |
| Software Management | Installed software, available updates and history. On Windows also updating and uninstalling. |
| Storage & Cleanup | What uses the space, forecasts, and cleanup with preview, confirmation, quarantine and restore. |
| System Snapshots | Records how the computer is set up and shows later what changed. |
| Investigations | Related findings grouped with a timeline that includes your actions, evidence, confidence and next steps. |
| Reports | HTML and JSON, and PDF on Windows. |
| Settings | Privacy, notifications, intervals, limits, data retention and how scores are calculated. |

## Principles

- **Local.** No telemetry and no account. Online lookups are off until you turn them on, and then run only when you press their button. The daily check for a new version of Sentinel runs only if you agree to it.
- **Nothing changes without you.** Every change is described first and runs only after you confirm it. Afterwards Sentinel checks whether it worked and writes it to the history.
- **Honest.** Findings say whether they were observed or inferred and how certain they are. Software that was not checked is never shown as safe.
- **No permanent administrator rights.** Sentinel runs without them. For single changes that need them, such as a firewall rule, Windows asks you each time.

## Try the engine

This runs the real collectors for 40 seconds and prints what they found. It changes nothing on the computer except for writing its database to the folder you name.

```
cargo run -p sentinel-core --example live -- an-empty-folder
```

The output contains your process names and connections. Look through it before you share it.

## Development

See [CONTRIBUTING.md](CONTRIBUTING.md) for the setup, [ARCHITECTURE.md](ARCHITECTURE.md) for the structure, [TESTING.md](TESTING.md) for the tests and [SECURITY.md](SECURITY.md) for the safety model.

This product uses data from the NVD API but is not endorsed or certified by the NVD. Licensed under the [MIT License](LICENSE).
