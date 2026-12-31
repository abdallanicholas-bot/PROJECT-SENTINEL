# Security

## Reporting a problem

Please use a private security advisory on GitHub (Security, then Report a vulnerability) instead of a public issue.

## Privacy

- Everything is stored in `%LOCALAPPDATA%\ProjectSentinel`. Reports go to `Documents\Sentinel Reports`.
- There is no telemetry.
- Online lookups are off by default. Once allowed, they run only on request. The check for new versions of Sentinel is a separate choice: Sentinel asks once, and checks daily only if you agree.

| Lookup | Destination | Sent |
| --- | --- | --- |
| Vulnerabilities | `services.nvd.nist.gov` | Product identity and version |
| Updates | Windows Package Manager and its sources | What `winget upgrade` sends |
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

## Other limits

- Sentinel runs without administrator rights and never asks for them.
- It does not start scanned files, end processes, change startup entries or install updates.
- External programs are started directly with separate arguments, never through a command shell.
- The interface may only open HTTPS pages, listed Windows settings pages and existing local paths.
- The interface loads no remote content. A content security policy enforces this.

Sentinel is not an antivirus program and does not replace one.
