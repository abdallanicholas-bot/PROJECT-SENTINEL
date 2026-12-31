# Testing

| Command | Covers |
| --- | --- |
| `cargo test -p sentinel-core` | Collectors, engines, database, cleanup safety, whole engine with a mock system |
| `cargo clippy --workspace --all-targets` | Rust lint |
| `npm test` | Interface logic and pages |
| `npm run test:ui` | The built interface in Microsoft Edge: navigation, search, filters, sorting, settings, themes, dialogs, confirmation, errors, empty states, small windows. Run `npm run build` first |
| `npm run test:app` | The packaged program with its own temporary data folder. Set `SENTINEL_EXE` to the program first |
| `npm run accuracy` | Vulnerability matching against real records and the known answers in `tests/accuracy/cases.txt`: old versions that must be reported, current ones that must not. The first run downloads about 120 MB and takes a quarter of an hour or more, so GitHub does not run it. The current versions in the list age, so replace them when you download fresh records |
| `npm run typecheck`, `npm run lint` | TypeScript |

## Results on 31 December 2026

| Suite | Passed | Failed |
| --- | --- | --- |
| Core unit tests | 107 | 0 |
| Core integration tests | 14 | 0 |
| Interface unit tests | 34 | 0 |
| Browser tests | 19 | 0 |
| Desktop helper tests | 3 | 0 |
| Packaged program tests | 5 | 0 |
| Known answers for vulnerability matching | 95 | 0 |

The symbolic link test counts as passed but checked nothing here: creating such links needs Developer Mode or administrator rights. The test with real junctions, which covers the same rule, did run.

The installer was run silently: it installed, the installed program started, and the uninstaller removed the program, its shortcuts and its entry in Windows.

`.github/workflows/installer.yml` repeats all tests for each push. It also removes the build tools from the test computer first, so that setup has to install them. It installs the published version before the new one, so that updating is tested too.

## Rules

- Tests that delete or move files use temporary folders with synthetic files. They never touch real user folders.
- The interface tests use the invented data in `src/test/fixtures.ts`. The application never loads it. When the engine's output changes, compare it with the fixtures using the `live` example.
- Browser tests save screenshots of every section to `test-results/shots`. Look at them after a visual change. Tests did not notice axis labels that read "100.0000%".
