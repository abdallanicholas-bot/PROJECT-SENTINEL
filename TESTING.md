# Testing

| Command | Covers |
| --- | --- |
| `cargo test -p sentinel-core` | Collectors, engines, database, cleanup safety, actions, recognising Sentinel itself, whole engine with a mock system |
| `cargo test -p sentinel-core --lib seven_simulated_days -- --ignored --nocapture` | Writes as many measurements as two weeks of monitoring and shows the size of the database |
| `cargo run -p sentinel-core --example probe -- <new folder>` | Prints what the newer sections read on this computer. Changes nothing outside the folder |
| `cargo clippy --workspace --all-targets` | Rust lint |
| `npm test` | Interface logic and pages |
| `npm run test:ui` | The built interface in Microsoft Edge: navigation, search, filters, sorting, settings, themes, dialogs, confirmation, errors, empty states, small windows. Run `npm run build` first |
| `npm run test:app` | The packaged program with its own temporary data folder. Set `SENTINEL_EXE` to the program first |
| `npm run accuracy` | Vulnerability matching against real records and the known answers in `tests/accuracy/cases.txt`: old versions that must be reported, current ones that must not. The first run downloads about 120 MB and takes a quarter of an hour or more, so GitHub does not run it. The current versions in the list age, so replace them when you download fresh records |
| `npm run typecheck`, `npm run lint` | TypeScript |

## Results on 31 December 2026

| Suite | Passed | Failed |
| --- | --- | --- |
| Core unit tests | 152 | 0 |
| Core integration tests: engine 15, actions 21, own components 11 | 47 | 0 |
| Interface unit tests | 51 | 0 |
| Browser tests | 24 | 0 |
| Desktop helper tests | 3 | 0 |
| Packaged program tests | 6 | 0 |
| Known answers for vulnerability matching | 95 | 0 |

These are the results on Windows. On GitHub's Ubuntu 22.04 and macOS computers, 137 core unit tests, 30 integration tests, 3 desktop helper tests and the 51 interface unit tests passed. The integration tests in `tests/unix.rs` read the real computer there, and close and end programs that they started themselves. The 21 tests of actions in `tests/actions.rs` are for Windows only, as are the actions.

Of the known answers, 0 of 39 affected versions were missed and 0 of 47 unaffected ones were reported. Three more are known gaps in the public records.

**Seven simulated days.** With the standard intervals the database holds 75 MB after 7 days of synthetic measurements, and still 75 MB after 7 more. This was written in under a minute. Sentinel itself has not run for 24 hours, 48 hours or 7 days, so nothing is claimed about its memory or processor use over such times.

The symbolic link test counts as passed but checked nothing here: creating such links needs Developer Mode or administrator rights. The test with real junctions, which covers the same rule, did run.

The installer was run silently: it installed, the installed program started, and the uninstaller removed the program, its shortcuts and its entry in Windows.

On Linux and Mac, `scripts/smoke-unix.sh` installs the finished download on a throwaway computer, starts it, reads the text of its window from a screenshot and checks that measurements arrive in the database. The packaged program tests need WebView2 and run only on Windows.

`.github/workflows/installer.yml` repeats all tests for each push. It also removes the build tools from the test computer first, so that setup has to install them. It installs the published version before the new one, so that updating is tested too.

## Rules

- Tests of actions use a mock of Windows, processes they start themselves, and test keys in the registry. The test that creates a real firewall rule runs only with `SENTINEL_SYSTEM_TESTS=1`, which is set on GitHub's throwaway computers. Do not set it on a computer you use.
- Tests that delete or move files use temporary folders with synthetic files. They never touch real user folders.
- The interface tests use the invented data in `src/test/fixtures.ts`. The application never loads it. When the engine's output changes, compare it with the fixtures using the `live` example.
- Browser tests save screenshots of every section to `test-results/shots`. Look at them after a visual change. Tests did not notice axis labels that read "100.0000%".
