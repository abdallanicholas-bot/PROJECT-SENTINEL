# Architecture

```
src/                    Interface: React, TypeScript, Tailwind
src-tauri/              Desktop shell: window, notification area icon, commands, notifications
crates/sentinel-core/   All monitoring, analysis and cleanup. Knows nothing about the interface
```

## Core

| Module | Responsibility |
| --- | --- |
| `collect` | Reads Windows through the `SystemProvider` trait. `WindowsProvider` is real, `MockProvider` serves the tests |
| `engines` | Pure decisions: performance, behavior, vulnerability matching, risk, correlation, reports |
| `storage` | Scans, the catalogue of cleanable places, safety checks, cleanup and quarantine |
| `db` | SQLite with a single writer, retention and settings |
| `engine` | Schedules the collectors, keeps the current state and answers the interface |

Three threads do the regular work: the sampler, activity (processes, network, analysis) and background (inventory, behavior, drives, retention). A collector that fails or panics is recorded in the monitoring status and tried again. It does not stop the others.

## Data flow

1. Collectors deliver snapshots.
2. Engines turn changes into **events** (what happened) and **findings** (what it means).
3. Risk scoring gives each finding a score with its parts, and one of three classes.
4. Correlation groups findings of the same application or moment into **investigations**.
5. The engine emits short event names such as `sample` or `findings`. The interface then asks for the data it shows.

## Interface

`lib/api.ts` is the only place that calls the backend. `useQuery` loads data, refreshes it on events and keeps the last good data when a refresh fails. Pages live in `pages`, shared parts in `components`. Navigation uses the address hash, so a finding or process can be linked.

Outside the desktop application there is no backend. The interface then says so and never shows invented values.

## Decisions

- **Prototypes are not frozen.** Tauri's `freezePrototype` option stops a dependency of the chart library from loading, which leaves the window empty. The content security policy allows only the program's own scripts.
- **Polling, not kernel tracing.** Event Tracing for Windows needs administrator rights. The cost is that very short activity can be missed.
- **Quarantine by moving.** A file is renamed or copied and verified, and the database entry is written first, so an interrupted move can be recovered.
- **Curated product identities.** A vulnerability is linked to a program by product identity, publisher and version range, not by a similar name.
