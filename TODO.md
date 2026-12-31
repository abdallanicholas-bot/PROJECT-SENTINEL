# To do

## Before the first release

1. Write the desktop shell in `src-tauri/src/main.rs`: commands, events, notifications, notification area icon, single instance, start-up errors.
2. Build the installer and the portable version. With the GNU toolchain, `WebView2Loader.dll` must be next to the program in both.
3. Test the packaged application: it starts, every section opens, monitoring delivers data, settings survive a restart.
4. Measure Sentinel's own CPU and memory use over a longer time.
5. Try "Open install location" and "Properties" by hand.
6. Sign the program. Without a signature, Windows SmartScreen warns about it.

## Later

- List scheduled tasks among the startup entries.
- Extend the product list for vulnerability matching.
- Continuous integration on a Windows runner.
