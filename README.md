# NemesIIS Host Mitigation

A PowerShell script that makes an IIS server harder to attack through **NemesIIS (CVE-2026-142748)** when you can't install the fix yet.

> **This is not a fix.** It only makes the vulnerable code harder to reach, using IIS's own features. Microsoft lists no workaround for this CVE. Patch the server if a patch exists for it. If none exists (for example Windows Server 2012 / 2012 R2), isolate the server and plan to replace or upgrade it.

## Who this is for

Administrators of IIS servers running ASP.NET on the .NET Framework that cannot take the **December 8, 2026 .NET Framework security update** — because no update exists for that Windows version, or because it can't be installed yet.

## What it covers

| CVE | What it is | How well this script covers it |
|---|---|---|
| **CVE-2026-142748** (NemesIIS) | Remote code execution in ASP.NET on IIS, fixed by the December 8, 2026 .NET Framework update | What the script was written for. Each of the three layers stopped the public proof of concept on its own. |
| **CVE-2026-105519** | IIS Forms-authentication bypass, fixed by the Windows out-of-band updates of December 10, 2026 | Partial, and only tested against one request shape. Layers 1 and 3 refused it; **Layer 2 does not stop it**. Install the Windows update where one exists. |

## How it works

The script adds up to three independent layers. Each one blocks the request shapes the published exploit chain uses.

| Layer | Where | What it does | What a blocked request gets |
|---|---|---|---|
| **1. Request Filtering** | Server-wide, built into IIS | Rejects non-ASCII characters in the URL path, double-escaped URLs, and specific path and query-string sequences (runs of three dots, quote characters, Unicode quotes and line separators, cookieless-session tokens, the stock target names `WinSxS` and `aspnet_webadmin`). Blocks cookieless tokens through a 1-byte limit on the `AspFilterSessionId` request header. | HTTP 404.5, 404.11, 404.12 or 404.18; 431 for the header limit on IIS 10 |
| **2. `targetFramework`** | Each ASP.NET 4.x application's `web.config` | Sets `<httpRuntime targetFramework>` to 4.6.2 or higher, which turns off legacy path handling (the traversal stage of the chain). Each change is tested live and reverted if the application starts failing. | The traversal no longer works |
| **3. URL Rewrite** | Server-wide global rules, only if the URL Rewrite module is installed | Aborts requests whose **raw** URL (path and query, before any decoding or rewriting) matches the same shapes, plus a second rule that aborts any request carrying a cookieless token. Removed automatically if normal requests start failing. | Connection aborted |

Layer 3 is the only layer that sees exactly what the client sent, so installing the URL Rewrite module is worthwhile. Layer 2 was reported by a researcher, is not listed by Microsoft, and is disputed as a complete fix.

## Requirements

- Windows PowerShell **3.0 to 5.1**, **64-bit**, run **as Administrator**
- The `WebAdministration` module: `Install-WindowsFeature Web-Scripting-Tools`
- Optional: the IIS URL Rewrite module (needed for Layer 3)

## Quick start

Run these in order, on the IIS server, from an elevated 64-bit PowerShell prompt.

**1. Look for signs of past exploitation — do this first.**

```powershell
.\NemesIIS-HostMitigation.ps1 -Hunt
```

Read-only. Run it before applying anything: applying the mitigation restarts app domains, which triggers normal recompilation and makes the evidence harder to read afterwards.

**2. Preview the changes.**

```powershell
.\NemesIIS-HostMitigation.ps1 -AuditOnly
```

Changes nothing. Shows what would be changed, and which recent *successful* requests the new rules would have blocked — that is your list of legitimate traffic that might break.

**3. Apply.**

```powershell
.\NemesIIS-HostMitigation.ps1
```

Backs up the IIS configuration, applies the layers, checks every site still answers the way it did before, then runs a self-test that sends blocked request shapes and confirms they are refused. Note the backup name it prints (like `nemesiis-20261209-153000`).

Try it on a non-production copy before production.

**4. Undo, if you need to.**

```powershell
.\NemesIIS-HostMitigation.ps1 -Rollback -BackupName nemesiis-20261209-153000
```

Undoes exactly what that run changed. After a rollback the server is no longer mitigated.

## What `-Hunt` checks

| Check | What it looks for |
|---|---|
| IIS logs | Exploit-shaped URLs in the path and query (since `-HuntSince`, default `2026-12-01`) |
| HTTP.sys error log | Requests rejected before they reached IIS |
| Temporary ASP.NET Files | Files compiled since that date, flagging any that reference exploit-chain paths |
| Web content | Files created or modified in web roots since that date |
| Running processes | Processes started by IIS worker processes right now |

Results are written as reports under the state folder (see below). One limit to know about: ASP.NET strips a cookieless token such as `/(S(...))/` from the URL before IIS logs it, so the token itself never appears in the logs — only the other parts of the request do.

If `-Hunt` reports generated files that reference an exploit-chain path, treat the server as compromised until proven otherwise.

## Options

**Loosening the rules (only if a real application needs it)**

| Switch | Effect | Cost |
|---|---|---|
| `-AllowHighBit` | Keeps non-ASCII URL paths working (sites with non-ASCII file or folder names, common on SharePoint and Exchange) | Weakens Layer 1: Unicode characters are then blocked only by the explicit deny sequences |
| `-AllowCookieless` | Does not block cookieless session / forms-auth tokens like `/(S(...))/` | Both published chains need such a token. Layer 1 then does **not** stop CVE-2026-105519 at all; only Layer 3's raw-URL rule still refuses it |
| `-AllowUnicodeQuotesInQuery` | Allows curly and fullwidth quotes in query strings (search forms receiving "smart quotes") | They stay blocked in the URL path |

**Choosing layers and sites**

| Switch | Effect |
|---|---|
| `-SkipRequestFiltering` | Do not apply Layer 1 |
| `-SkipTargetFramework` | Do not apply Layer 2 (no `web.config` is touched) |
| `-SkipUrlRewrite` | Do not apply Layer 3 |
| `-ExcludeSite <names>` | Leave these sites out of Layer 2. Layers 1 and 3 are always server-wide |

**Other**

| Switch | Mode | Effect |
|---|---|---|
| `-NoAutoUndo` | Apply | Report regressions but do not automatically undo the change that caused them |
| `-Force` | Apply | Continue even if ASP.NET is not detected in IIS |
| `-Force` | Rollback | Restore `web.config` files even if they were edited after the run |
| `-FullRestore` | Rollback | Also restore the whole IIS configuration backup from that run. **This reverts every IIS configuration change made since, not only this script's** |
| `-HuntSince <date>` | Hunt | How far back to look (default `2026-12-01`) |
| `-ImpactDays <n>` | AuditOnly | How many days of logs the impact preview covers (default 14) |
| `-StateRoot <path>` | All | Where state is kept (default `%ProgramData%\NemesIIS-Mitigation`) |

## What might break

- Layer 1 blocks **any** legitimate URL that contains a non-ASCII character, three consecutive dots, or a cookieless token. `-AuditOnly` shows which recent requests would be affected.
- Sites that host **Exchange, SharePoint, WSUS, RD Web Access or Configuration Manager** are skipped for Layer 2, because their `web.config` is vendor-managed. Layers 1 and 3 still apply to them, since those are server-wide.
- Application pools on **.NET 3.5 (CLR v2.0)** cannot use Layer 2 and rely on Layers 1 and 3.
- An application that forces `UseLegacyPathHandling=true` in its own `web.config` cancels Layer 2 until that override is removed by hand.

## Where it keeps its files

Everything is stored under `%ProgramData%\NemesIIS-Mitigation`, one folder per run:

- `nemesiis-<date>-<time>` — an apply run: its manifest (what was changed), copies of the `web.config` files it edited, and a transcript
- `hunt-<date>-<time>` — a hunt run: its reports

Nothing is left in web roots. Each apply run also takes an IIS configuration backup with the same name (`Backup-WebConfiguration`).

## What was tested

Tested on three hosts (revision of 2026-12-12):

- **Windows Server 2012 R2, IIS 8.5, PowerShell 4.0, .NET 4.8 without the fix:** the public proof of concept ([dinosn/CVE-2026-142748](https://github.com/dinosn/CVE-2026-142748), harmless marker payload) succeeded before the mitigation and after every rollback, and was refused with Layer 1 alone, Layer 2 alone, Layer 3 alone, and all three together. `-Hunt` found the traces the exploit left.
- **Windows Server 2019, IIS 10, already patched, hosting third-party web applications:** `-Hunt`, `-AuditOnly`, apply of all three layers, self-test and `-Rollback`.
- **Windows Server 2022, IIS 10, hosting a vendor-managed web application:** `-Hunt`, `-AuditOnly`, apply, self-test and `-Rollback` (Layers 1 and 3).

**Not tested:**

- Exploit chains or payloads other than that one proof of concept and simple variants of it
- Windows Server 2012 and 2008 R2
- Exchange and SharePoint
- Sites with their own request-filtering overrides
- Layer 2 on a real application (only on an empty site)

## Known issues in the script

These are open and not yet fixed. They matter mostly on servers where people who are not administrators can log in or can edit site content.

1. **The state folder's parent is not locked down.** Each run's folder is restricted to Administrators and SYSTEM, but `%ProgramData%\NemesIIS-Mitigation` itself is not. A non-administrator who creates that folder first could plant a run folder; a later `-Rollback` would then trust its manifest and copy files as Administrator. *Until fixed:* before first use, create the folder yourself and restrict it to Administrators and SYSTEM, or pass `-StateRoot` pointing at a folder that already is (use the same `-StateRoot` again for `-Rollback`).
2. **Hunt reports can carry spreadsheet formulas.** The CSV reports contain URLs taken from IIS logs, which an attacker controls. *Until fixed:* open them in a text editor or import them as text, not by double-clicking into Excel.
3. **`web.config` files are parsed without disabling external entities.** A hostile `web.config` could make the administrator's session contact a remote server. *Until fixed:* be cautious on servers where untrusted people can edit site `web.config` files.

## Verifying your copy

The script is stored byte-for-byte with Windows (CRLF) line endings, and its SHA-256 is in `SHA256SUMS`.

```powershell
Get-FileHash .\NemesIIS-HostMitigation.ps1 -Algorithm SHA256
```

On PowerShell 3.0, which has no `Get-FileHash`, use `certutil -hashfile .\NemesIIS-HostMitigation.ps1 SHA256`. On Linux or macOS: `sha256sum -c SHA256SUMS`.

## Disclaimer

Provided as is, with no warranty. It changes IIS configuration on the server it runs on. Read the comment block at the top of the script, run `-AuditOnly` first, and test on a non-production copy before using it in production.
