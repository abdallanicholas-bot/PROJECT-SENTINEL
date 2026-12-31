# Architecture

```
src/                    Interface: React, TypeScript, Tailwind
src-tauri/              Desktop shell: window, notification area icon, commands, notifications
crates/sentinel-core/   All monitoring, analysis and cleanup. Knows nothing about the interface
```

## Core

| Module | Responsibility |
| --- | --- |
| `collect` | Reads the system through the `SystemProvider` trait. `WindowsProvider` and `UnixProvider` (Linux and macOS) are real, `MockProvider` serves the tests |
| `engines` | Pure decisions: performance, behavior, vulnerability matching, risk, health score, snapshots, rules, correlation, recognising Sentinel itself, reports |
| `actions` | The registry of everything Sentinel can change, its checks, and the `ActionHost` trait. `WindowsHost` and `UnixHost` are real, `MockHost` serves the tests |
| `storage` | Scans, the catalogue of cleanable places, safety checks, cleanup and quarantine |
| `platform` | What the system is called and how its paths look. Shared code asks this module instead of checking the system itself where possible |
| `db` | SQLite with a single writer, retention and settings |
| `engine` | Schedules the collectors, keeps the current state and answers the interface |

Three threads do the regular work: the sampler, activity (processes, network, analysis) and background (inventory, behavior, drives, retention). A collector that fails or panics is recorded in the monitoring status and tried again. It does not stop the others.

## Data flow

1. Collectors deliver snapshots.
2. Engines turn changes into **events** (what happened) and **findings** (what it means).
3. Risk scoring gives each finding a score with its parts, and one of three classes.
4. Correlation groups findings of the same application or moment into **investigations**.
5. The engine emits short event names such as `sample` or `findings`. The interface then asks for the data it shows.

## Actions

The interface never sends a command. It sends one of a fixed set of typed requests, for example "switch off this startup entry".

1. **Prepare.** The core looks the target up itself, decides whether the action is allowed, and returns a preview with a token that works once.
2. **Confirm.** The answer must fit the risk of the action: a click, a tick or a typed name.
3. **Check again.** The target must still be what the preview showed. A process is named by its ID and start time, an entry by its place, name and command.
4. **Run.** If administrator rights are needed, Sentinel starts itself for this one operation. The elevated copy reads one typed operation, checks it again from the start, carries it out and ends.
5. **Verify.** The core reads the state from the system. Only this decides between completed and failed. If it cannot tell, the action is marked for a look.
6. **Record.** Every step is stored in `actions`, which clearing the history does not remove.

Undo is an action too and takes the same way.

## Interface

`lib/api.ts` is the only place that calls the backend. `useQuery` loads data, refreshes it on events and keeps the last good data when a refresh fails. Pages live in `pages`, shared parts in `components`. Navigation uses the address hash, so a finding or process can be linked.

Outside the desktop application there is no backend. The interface then says so and never shows invented values.

## Systems

Windows, Linux and macOS share the engines, the database and the interface. What differs is in `collect/win_*.rs` and `collect/unix/`, `actions/win.rs` and `actions/unix.rs`, the cleanup catalogue, and `src-tauri/src/desktop/`. `actions::supported` decides which actions exist on a system. `src/lib/platform.ts` hides the controls for the others, but the core refuses them in any case.

## Decisions

- **Prototypes are not frozen.** Tauri's `freezePrototype` option stops a dependency of the chart library from loading, which leaves the window empty. The content security policy allows only the program's own scripts.
- **Polling, not kernel tracing.** Event Tracing for Windows needs administrator rights. The cost is that very short activity can be missed.
- **Quarantine by moving.** A file is renamed or copied and verified, and the database entry is written first, so an interrupted move can be recovered.
- **One health score.** Overview and System Health use the same one. It is an average with a limit, so one serious problem cannot be averaged away.
- **Curated product identities.** A vulnerability is linked to a program by product identity, publisher and version range, not by a similar name.
