# Contributing

## Setup

You need Windows 10 or 11, Node.js 22 or newer, Rust, and one of these toolchains:

- **MSVC:** Visual Studio Build Tools with the C++ workload.
- **GNU:** Rust's `x86_64-pc-windows-gnu` toolchain and a MinGW-w64 GCC such as WinLibs in `PATH`. This one was used so far and needs no administrator rights.

```powershell
npm ci
```

Start it for development:

```powershell
npm run tauri dev
```

Build the program and the installer, which appears in `target\release\bundle\nsis`:

```powershell
npm run tauri build
```

Then build the portable version in `dist-portable`:

```powershell
npm run portable
```

## Before a commit

Run `cargo fmt --all`, `cargo clippy --workspace --all-targets` and the tests in [TESTING.md](TESTING.md).

## Rules

- Never delete, move or change user files outside the cleanup module and its checks. A new cleanup place needs an entry in the catalogue and a test.
- Never act on the user's behalf without a preview and a confirmation.
- Say what was observed, what was inferred and what is not known.
- New network requests need the user's consent and an entry in [SECURITY.md](SECURITY.md).
- Text in the interface is short and free of technical terms where possible.
