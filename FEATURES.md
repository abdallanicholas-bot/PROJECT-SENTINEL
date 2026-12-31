# Feature support

What version 1.3.0 can do, and how far each part goes. "Partly" always says what is missing.

| Status | Meaning |
| --- | --- |
| Full | Works as described and is covered by tests |
| Partly | Works, with the limits named here |
| Permission | Needs administrator rights, which Windows asks for each time |
| Hardware | Depends on what the computer reports |
| No | Not implemented |

The tables describe Windows. The last section says what is different on Linux and Mac.

## Actions

| Feature | Status | Notes |
| --- | --- | --- |
| Preview, confirmation by risk, check afterwards, history | Full | Applies to every change except cleanup, which has its own preview and history |
| Undo | Partly | Startup entries, tasks, services, firewall rules and Sentinel's settings. Not for updates, removed software and ended processes |
| Ask a program to close, force a process to end | Full | Core parts of Windows, protected processes and security programs are refused |
| Startup entries on or off | Full | Entries for all users: Permission. RunOnce entries: No |
| Scheduled tasks on or off | Permission | Tasks that belong to Windows are refused |
| Start type of a service | Permission | Services of Windows and protected services are refused |
| Update software | Partly | Only what Windows Package Manager knows. No download from anywhere else |
| Uninstall software | Partly | Windows Package Manager with the program's own uninstaller, or Windows for Store apps. Files left behind are not removed |
| Block a program or address | Permission | Only rules that Sentinel created can be changed or removed |
| Restore a snapshot | Partly | Startup entries, tasks, services, Sentinel's own firewall rules and settings, one at a time |
| Dismiss, acknowledge, investigate, resolve findings | Full | The evidence is kept. A resolved finding opens again if it is still measured |

## Monitoring

| Feature | Status | Notes |
| --- | --- | --- |
| CPU, cores, memory, commit charge, disk, network | Full | |
| GPU | Hardware | Load of the busiest engine. No temperature or memory |
| Processes: list, tree, by application, history | Full | Windows hides the path of some system processes |
| Disk use per process | Partly | Windows counts files, network and devices together |
| Repeated restarts and unusual numbers of child processes | Full | While Sentinel runs |
| Connections with first contact and address owner | Partly | Read at intervals, so very short ones are missed. No data volume per connection |
| Reputation and network number (ASN) of an address | No | No reputation service is asked, and unfamiliar addresses are not called dangerous |
| Hardware and Windows details | Hardware | |
| Drive health | Hardware | The state Windows reports: healthy, warning, critical, unknown or not supported. No raw SMART values |
| Crashes, hangs, shutdowns, blue screens, driver and service failures | Full | At most 400 entries of each kind |
| Health score | Full | Every lost point is listed |

## Software and vulnerabilities

| Feature | Status | Notes |
| --- | --- | --- |
| Installed software with version, date, folder, publisher | Partly | Programs do not always register all of it |
| NVD records with CVSS, affected versions and references | Partly | A curated list of products. Everything else is shown as not covered |
| CISA list of known attacks | Full | |
| Advisories read directly from vendors | No | The links in the NVD records lead to them |
| Support status | Partly | A short built-in list of products |

## Startup, storage, history

| Feature | Status | Notes |
| --- | --- | --- |
| Startup entries, tasks at sign-in or startup, services of programs | Partly | No shell extensions, drivers, browser add-ons or background Store apps |
| Startup impact | No | Windows gives no reliable value without administrator rights |
| Cleanup with preview, quarantine and restore | Full | Only places in a fixed catalogue |
| Snapshots and comparison | Full | A list of settings, not a backup |
| Maintenance rules | Full | Six kinds. They notify and never act |
| Investigations with a timeline and gaps | Full | A time connection is not proof of a cause |
| Reports | Full | PDF needs Microsoft Edge |

## Program

| Feature | Status | Notes |
| --- | --- | --- |
| Installer, portable version, update notice | Full | |
| Automatic installation of a new Sentinel version | No | On purpose. Sentinel shows a link |
| Digital signature | No | Needs a certificate. Windows shows the publisher as unknown |

## Linux and Mac

Everything not named here works as described above.

| Feature | Linux | Mac | Notes |
| --- | --- | --- | --- |
| Close or end a process | Full | Full | Only your own programs. The desktop session is refused. "Close" asks the program to end, which not every program answers with a question about unsaved work |
| Startup entries, services | Partly | Partly | Shown, not switched. macOS does not tell programs about login items that an app registers in its own bundle |
| Firewall section, scheduled tasks | No | No | System Health still shows whether the firewall is on, if the system tells |
| Updates | Partly | Partly | Shown from the lists of apt or Homebrew, which Sentinel does not refresh. Not installed |
| Uninstall software | No | No | |
| Connections | Partly | Partly | Linux names the program only for your own connections. macOS lists only those of your own programs |
| Disk load, GPU | Hardware | Partly | macOS has no counter for the share of time a drive is busy. GPU load on Linux needs a driver that reports it |
| Vulnerabilities | Partly | Partly | Packages of a Linux distribution are not judged: distributions repair them without a new version number |
| Digital signatures | No | Full | Linux programs have none |
| Watching changes in personal folders | Full | Full | Off at first on macOS, which asks for permission for each folder |
| Drive health | Partly | Hardware | Linux gives it to administrators only on many computers |
| Cleanup | Full | Full | Another catalogue: browsers, chat programs, editors, pip, Yarn, Homebrew, preview pictures. `/tmp` is never touched |
| Leftover folders of removed programs | No | No | Not every program is registered there, so a guess could be wrong |
| PDF reports | No | No | HTML can be printed to PDF in a browser |
| Undo and restoring a snapshot | Partly | Partly | Only Sentinel's own settings and cleaned files |
