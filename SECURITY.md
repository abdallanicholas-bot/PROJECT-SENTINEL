# Security

## Reporting a problem

Please use a private security advisory on GitHub (Security, then Report a vulnerability) instead of a public issue.

## Privacy

- Everything is stored in one folder: `%LOCALAPPDATA%\ProjectSentinel` on Windows, `~/.local/share/ProjectSentinel` on Linux and `~/Library/Application Support/ProjectSentinel` on Mac. Reports go to `Sentinel Reports` in your documents.
- There is no telemetry.
- Online lookups are off by default. Once allowed, they run only on request. The check for new versions of Sentinel is a separate choice: Sentinel asks once, and checks daily only if you agree.

| Lookup | Destination | Sent |
| --- | --- | --- |
| Vulnerabilities | `services.nvd.nist.gov` | Product identity and version |
| Known attacks | `www.cisa.gov` | Nothing about you or your software |
| Updates, and installing or removing software you confirmed | Windows Package Manager and its sources | What `winget` sends. Linux and Mac: nothing, the list on the computer is read |
| New version of Sentinel | `api.github.com` | Nothing about you or your software |
| Owner of an address | `rdap.org` and the registry it points to | The IP address |

As with any connection, the service sees your IP address. Sentinel only shows a link to a new version. Your browser downloads it, and you start it yourself.

Looking up host names is a separate setting and asks your DNS server.

## Cleanup

Cleanup can only touch places in a fixed catalogue of caches, temporary files, logs and crash dumps.

1. A preview lists every file. The confirmation must name the same plan, number of files and total size.
2. Before each file is moved, its path, size and time are checked again. Changed files are skipped.
3. Paths outside the approved root, network paths, protected folders, and anything reached through a junction or symbolic link are refused.
4. Personal file types in temporary folders are refused.
5. Caches of running programs are blocked.
6. Files go to quarantine. If they do not fit, permanent deletion needs a second, separate confirmation.
7. Restoring never overwrites an existing file. Quarantine is never emptied automatically.

## Actions

How a change runs is described in [ARCHITECTURE.md](ARCHITECTURE.md#actions). These limits are enforced in the core and, where administrator rights are used, again in the elevated copy:

- Only the registered actions exist. There is no action that takes a command or a script.
- Core processes of Windows, protected processes and security programs cannot be ended.
- Tasks and services of Windows cannot be switched. Startup entries are switched the way Task Manager does it, and are never deleted.
- A firewall rule blocks one program, one address or both. Rules that would block everything, a part of Windows, Microsoft Defender or the computer itself are refused. Only rules that Sentinel created can be changed. The firewall itself cannot be turned off.
- Software is updated only through Windows Package Manager, which checks the hash of the installer. Sentinel does not accept license terms for you and does not skip that check.
- On Linux and Mac only processes, cleanup and Sentinel's own settings can be changed. All other actions are refused by the core and not shown. Processes of the system, of other accounts and of the desktop session cannot be ended. The process is checked again right before the signal is sent.
- If the program file of Sentinel was changed while it runs, actions are refused.

**What this cannot prevent.** Sentinel is installed in your user folder and is not signed. A malicious program that already runs as you could replace it and wait for the next request for administrator rights, as with every program installed this way. Windows then shows the publisher as unknown, just as for the real one.

## Recognising Sentinel itself

Sentinel leaves its own parts out of findings about unusual behavior. It recognises them by file contents, folder and the process that started them. A program that is only named like Sentinel gets no special treatment. Settings lists every recognised part and why.

## Other limits

- Sentinel runs without administrator rights. Windows asks for them for a single change, never at the start. On Linux and Mac Sentinel never asks for them.
- It does not start scanned files, and does not act on its own.
- The diagnostic file holds counts and states only. You see it before it is saved, and Sentinel never sends it.
- External programs are started directly with separate arguments, never through a command shell.
- The interface may only open HTTPS pages, listed settings pages of the system and existing local paths.
- The interface loads no remote content. A content security policy enforces this.

Sentinel is not an antivirus program and does not replace one.
