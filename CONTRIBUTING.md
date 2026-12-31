# Contributing

## Setup

The easy way: open `Install Project Sentinel.cmd`. It installs the missing tools, builds the program and starts the installer. The steps below are for working on the code.

The GNU resource compiler fails when the path of the build folder contains a space. Setup avoids this. If you build by hand in such a folder, set `CARGO_TARGET_DIR` to a path without spaces.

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

### Linux and Mac

You need Node.js 22 or newer and Rust from [rustup.rs](https://rustup.rs). On a Mac, also `xcode-select --install`. On Ubuntu or Debian, also:

```
sudo apt install build-essential libwebkit2gtk-4.1-dev libayatana-appindicator3-dev librsvg2-dev patchelf
```

`npm ci` and `npm run tauri dev` work as on Windows. `bash scripts/package-unix.sh` builds the downloads.

## Publish a version

Change the version in `package.json`, merge it, and push a tag with the same number, such as `v1.0.0`. GitHub then runs the tests, builds the downloads for each system on clean computers, tests the installed programs and publishes the release. The steps are in `.github/workflows/installer.yml`.

## Before a commit

Run `cargo fmt --all`, `cargo clippy --workspace --all-targets` and the tests in [TESTING.md](TESTING.md).

## Rules

- Never delete, move or change user files outside the cleanup module and its checks. A new cleanup place needs an entry in the catalogue and a test.
- Never act on the user's behalf without a preview and a confirmation.
- Say what was observed, what was inferred and what is not known.
- New network requests need the user's consent and an entry in [SECURITY.md](SECURITY.md).
- Text in the interface is short and free of technical terms where possible.
