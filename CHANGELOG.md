# Changelog

All notable changes to Warden are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.9.0] - 2026-12-29

A redesigned app: everything the command line can do, from the window.

### Added
- **Overview with one clear status** — "You're protected", "N items need
  attention" or "Threats found" — a **Quick scan** button, clickable numbers,
  the next things to fix (each with a button that goes to the page that fixes
  it) and recent scans.
- **Protection** page: every posture check (engines, signatures, rule packs,
  post-quantum readiness, schedules, quarantine, network use, audit trail,
  retention, secret storage) with what to do about it, plus the audit trail's
  integrity and its latest entries.
- **Schedules** page: add and remove recurring scans and sweeps, each with a
  health check from the operating system's scheduler.
- **Detection rules** page: the state of each engine, signed rule packs
  (install from a file, roll back, remove) and trusted publishers (trust /
  stop trusting). Unsigned packs cannot be installed from the dashboard.
- **Settings** page: every setting, grouped and explained in plain language,
  saved as you change it with the same validation as `warden config set`, and
  recorded in the audit trail (`source: dashboard`).
- **About** page with a **Check for updates** button: one request to GitHub's
  public releases API, only when clicked, refused in offline mode. Warden still
  never checks by itself.
- **Browse…** folder chooser for scans, schedules and rule packs, and one-click
  Home / Desktop / Documents / Downloads (found through Windows' Known Folders
  and Linux's XDG user dirs, so OneDrive-redirected folders work). It lists
  names only and never opens a file.
- **History**: open any saved report.
- A running-scan indicator in the top bar, counts in the sidebar (files in
  quarantine, checks needing attention), and page links (`#settings`).

### Changed
- **No console window on Windows.** The Desktop and Start Menu shortcuts now
  run `warden-launcher.exe`, a small windowed program (new release asset
  `warden-launcher-windows-x64.exe`, built in CI from
  `packaging/launcher/WardenLauncher.cs` and checksummed like the main binary)
  that starts `warden.exe gui` with no console at all. The Linux menu entry no
  longer opens a terminal either. If Warden can't start, it says why in a
  message box instead of in a console nobody can see.
- **One copy at a time.** Opening Warden while it is already open shows the
  open window instead of failing because the port is taken. On Windows the port
  is now claimed exclusively.
- The sidebar is grouped (Protect / Results / Manage) and is a labelled
  navigation with `aria-current`, replacing the tab list.
- The settings table moved to `warden/settings.py`, shared by the CLI and the
  dashboard.

### Fixed
- Schedule names, rule-pack names, key ids and report ids were checked with
  patterns that also accepted one trailing newline (Python's `$`), so a schedule
  named `nightly` followed by a newline could be registered and break its cron
  line. All of them now match the whole string exactly. Found by the fuzz tests.

### Accessibility
- Re-audited: axe-core 4.14 on 19 views/states × 2 themes × 2 viewport sizes —
  0 violations; keyboard, focus, dialog, reflow (320 px) and target-size checks
  pass on all ten pages.

## [0.8.0] - 2026-12-09

Warden behaves like a Windows app.

### Added
- **Its own window.** The dashboard opens in an app window (no address bar or
  tabs, its own taskbar icon) using Microsoft Edge, which every Windows 10/11
  PC has, or Chrome, Chromium or Brave — on Linux and macOS too. **Closing the
  window quits Warden**; a reload or a second window does not. Without such a
  browser, or with `warden gui --browser-tab`, it opens in a normal tab as
  before.
- **Listed in Settings → Apps → Installed apps** on Windows, with version,
  size, icon and a working **Uninstall** button (per user; no admin rights).
  Uninstalling keeps your `~/.warden` data, like `install.ps1 -Uninstall`.

### Changed
- Release signing moved to cosign 3: `SHA256SUMS` is now signed with a single
  Sigstore bundle, `SHA256SUMS.sigstore.json`, instead of `SHA256SUMS.sig` +
  `SHA256SUMS.pem`. `scripts/verify-release.sh` and docs/VERIFY.md handle both.
  The signature is verified in the workflow before anything is published, and
  release rehearsals now sign and verify a throwaway file to catch toolchain
  breakage before a tag is pushed.

### Fixed
- Windows installer (`install.ps1`): on Windows PowerShell 5.1, the one built
  into Windows, it refused to install because it read the checksum file as
  bytes instead of text ("SHA256SUMS does not list warden-windows-x64.exe").
  It failed safe, but it failed. The download also no longer shows the progress
  bar, which made it many times slower.

## [0.7.0] - 2026-12-08

Post-quantum hardening, plus security and reliability fixes.

### Added — post-quantum
- **Hybrid rule-pack signatures.** `warden rules keygen` now makes an Ed25519 +
  ML-DSA-65 (NIST FIPS 204) key, and packs signed with it carry both
  signatures. A hybrid key accepts a pack only if **both** verify, so forging
  an update needs the classical and the post-quantum scheme broken. The
  post-quantum half cannot be stripped off, and the two signature formats sign
  different domain strings.
- Classical Ed25519 keys and signatures from 0.5–0.6 keep working. The new
  setting `require_pq_signatures` refuses them.
- `rules list`, `rules keys`, `rules verify` and `rules install` show each
  signature's type; `rules trust` warns about a classical key.
- `warden status` shows whether HTTPS can use the hybrid X25519 + ML-KEM-768
  key exchange (needs OpenSSL 3.5+); `warden posture` has a "Post-quantum
  readiness" check.
- Release binaries are built with Python 3.14 and bundle OpenSSL 3.5 on
  Windows, macOS and Linux x64, so online lookups from those binaries use the
  hybrid post-quantum key exchange (Cloudflare and VirusTotal both accept it).
  The Linux arm64 binary still has OpenSSL 3.0 (classical key exchange).
- [docs/QUANTUM.md](docs/QUANTUM.md): every use of cryptography in Warden and
  what a quantum computer would do to it.

### Security
- Updated `certifi` (2026.11.20) and `setuptools` (84.2.1) in the release lock
  (a critical and a low advisory).
- Every quarantine file path built from an entry id goes through one helper
  that requires a Warden-made id and checks the result stays inside the
  quarantine folder.
- The dashboard serves static files only from the fixed list that ships with
  it; no file path is built from the request.

### Fixed
- Dashboard: two scans started at the same moment could both get past the
  limit of two concurrent scans (seen as three on a slow machine). The check
  and the start now happen atomically.
- Dashboard: a refused request (wrong origin, missing token) could reach the
  browser as a dropped connection on Windows instead of a clear error.

## [0.6.0] - 2026-10-05

An accuracy and compliance release: a real accessibility audit (which found and
fixed failures), an audit trail, license notices, and documentation of exactly
which standards do and do not apply.

### Accessibility — fixed
A full audit of the dashboard (axe-core plus scripted keyboard, reflow, contrast
and target-size checks; every view, both themes, desktop and phone) found
WCAG 2.1 AA failures that the earlier self-check had missed. All are fixed:

- **Dark theme contrast (1.4.3):** white text on the primary / pressed fill was
  3.74:1, on the danger fill and "Critical" badge 2.52:1, selected navigation
  4.08:1. All text is now at least 4.5:1 in both themes.
- **Hover (1.4.3):** hovering a filled button replaced its fill with light grey
  under white text.
- **Reflow (1.4.10):** the page scrolled sideways at 320 CSS px / 400 % zoom.
- **Non-text contrast (1.4.11):** input and button boundaries were about 2:1.
- **Errors (3.3.1, 3.3.3):** errors showed only in a message that disappeared;
  they are now persistent, next to the form, tied to the field, and say how to
  fix the problem.
- **Status messages (4.1.3):** results containers were live regions and progress
  was announced on every update; now one throttled announcement, and focus moves
  to the result when a scan ends.
- Also: stopped screen landmark, dialog makes the page inert, 24 px checkboxes,
  row buttons name the file they act on, new-tab links say so, forced-colours
  (Windows High Contrast) support, per-view page titles.
- `tests/test_accessibility.py` recomputes every colour pair for both themes in
  CI; `packaging/a11y_audit.py` is the browser audit. Conformance report:
  `docs/ACCESSIBILITY.md`.

### Added
- **Audit trail** (`warden audit show | verify | export | prune`): an append-only,
  hash-chained record of scans, quarantine actions, setting changes, rule-pack
  and trusted-key changes, schedule changes and online lookups, with time, OS
  user and host. Never contains secrets or file contents. `audit_log` setting.
- **`warden posture`**: engines and signature freshness, rule packs, recurring
  scans, last scan, quarantine encryption, network use, audit-trail integrity,
  retention, data-folder access and secret storage, each with a recommendation.
  `--json` for evidence, `--strict` for automation.
- **`warden licenses`** and bundled **third-party license notices** in every
  binary, generated at build time for exactly the versions inside it.
- **History retention:** `history_retention_days` (applied when a report is
  saved) and `warden history prune --older-than`.
- Scan history records whether a scan was complete.
- **OpenSSF Scorecard** and **CodeQL** workflows, Dependabot for the pinned
  Actions, and a weekly CI run so `pip-audit` catches new advisories.
- `docs/COMPLIANCE.md` (which standards apply to Warden; mapping to SOC 2,
  ISO 27001, HIPAA, PCI DSS, NIST controls; what Warden is *not*) and
  `docs/ACCESSIBILITY.md`.

### Fixed
- **`warden scan … > NUL`, and any scan whose output was not a UTF-8 stream,
  crashed** with `UnicodeEncodeError` from the progress spinner. Output now
  replaces characters the stream cannot encode, and the spinner falls back to
  ASCII.
- The dashboard's scan summary labelled any threat **"Critical"**; it now shows
  the worst verdict actually found.
- History and "Recent activity" showed incomplete scans as **"Clean"**; they are
  now marked incomplete (dashboard and `warden history list`).
- `SECURITY.md` directed reporters to GitHub's private vulnerability reporting,
  which was **not enabled** on the repository. It is now.
- `warden config set` silently clamped out-of-range values; it now says so.
- README screenshots were out of date.

### Changed
- The README no longer describes accessibility as merely "self-assessed
  targets"; it states what was tested and how.
- Publishing a release now requires a rehearsal build first (`RELEASING.md`).

## [0.5.1] - 2026-10-04

The first complete release of the 0.5 series. **v0.5.0 was tagged but never fully
published:** its Intel macOS build failed, which left the release without
`SHA256SUMS`, so it was withdrawn to a pre-release. Everything listed under 0.5.0
below ships here.

### Fixed
- **Intel macOS binary:** the crypto library publishes no Intel-macOS wheel, so it
  is compiled during the build; linked dynamically it loaded the wrong
  `libssl.3.dylib` inside the packaged binary and failed. OpenSSL is now linked
  statically for that build, and the library is told not to require OpenSSL's
  optional legacy provider.
- **Releases publish all-or-nothing.** Binaries are no longer attached as each
  platform finishes; a single publishing step uploads binaries, checksums,
  signature and SBOMs together only after every platform has built and passed
  its smoke test. A partial build can no longer produce a release that the
  fail-closed installers refuse.
- When the crypto library cannot be loaded, the error now says why.

## [0.5.0] - 2026-10-04

A hardening and capability release. Existing commands and options keep working;
everything below is additive unless marked **Changed**.

### Added — detection
- **Archive scanning.** zip (and jar/docx/apk…), tar, tar.gz/bz2/xz, gzip, bzip2
  and xz are opened **in memory** (nothing is extracted to disk), nested up to
  three levels, with hard limits on members, member size, total size and
  compression ratio. Decompression bombs, encrypted members and partially
  inspected archives are reported. `--no-archives` / `scan_archives` to disable.
- **Document inspection** (new `documents` engine): Office macros in legacy
  (OLE) and modern (OOXML) files — VBA source is located and decompressed, and
  auto-run macros that launch programs or download are flagged — plus macro in a
  macro-free extension, remote-template injection, PDF JavaScript / launch
  actions / embedded files, and RTF embedded/Equation-Editor objects.
- **Executable metadata for PE, ELF and Mach-O** (format, architecture, type,
  sections, import hash, embedded signature) attached to results, with new
  structural heuristics (writable+executable sections/segments, section-less or
  UPX-packed ELF, unsigned Apple-Silicon Mach-O).
- **Publisher signature status** (Authenticode on Windows, `codesign` on macOS)
  shown for flagged executables.
- **Linux and macOS persistence detection in the sweep:** systemd units, cron,
  XDG autostart, shell start-up files, init scripts, `ld.so.preload`;
  LaunchAgents/LaunchDaemons, login items, periodic scripts. Entries are judged
  on what they launch (download-and-run, reverse shells, world-writable or hidden
  targets, library injection).
- **ClamAV signature freshness:** database version and age in `warden status`,
  with a warning when it is missing or more than 7 days old.
- `warden inspect <file>` — hashes, format, signature and archive listing.

### Added — rule packs
- **Signed, versioned rule packs with rollback** (`warden rules …`): Ed25519
  signatures checked against a trust store you control, manifest hash and
  member-name validation, compile check before activation, downgrade refusal,
  atomic activation, `rollback`, and re-verification of installed files on every
  scan. See `docs/RULE_PACKS.md`.

### Added — quarantine
- **Restore verifies content** against the hash recorded at quarantine time and
  can no longer clobber a file that appears mid-restore.
- **Re-scan before restore:** `quarantine restore --rescan`, `quarantine rescan
  [--all]`; the dashboard always re-scans and asks again if still detected.
- `quarantine purge` (by age, retention setting, restored, or all; dry-run and
  confirmation), `quarantine export` / `import` (portable bundles whose payload
  stays neutralized; optional password).
- **Optional authenticated encryption** of quarantined files (AES-256-GCM,
  `quarantine_encryption`), key in the OS secret store.

### Added — privacy and control
- **Offline mode:** `--offline`, `WARDEN_OFFLINE=1` or `offline: true` block every
  network request before a connection is opened.
- **`warden privacy`:** what is stored locally, what can be sent and to whom, how
  to erase it.
- The VirusTotal API key is stored in the OS secret store (DPAPI / Keychain /
  libsecret) instead of plaintext in `config.json`.
- Scans can be **cancelled** (Ctrl+C once, or the dashboard's Cancel button) and
  bounded (`--timeout`, `--max-files`).
- `warden schedule doctor` — checks that scheduled scans will really run
  (missing/disabled/moved tasks, failed last runs, stopped cron, orphans);
  `warden schedule test <name>` runs one now in a scheduler-like environment.
- Scan reports name the engines that did **not** take part, and why.

### Added — dashboard
- Strict Content-Security-Policy and hardening headers; cross-origin requests
  refused; non-loopback bind refused; the page states it is local-only.
- Cancel button, per-job time and file limits, race-free concurrency cap,
  bounded result memory.
- **Quit Warden** button (stops the server).
- Incomplete scans are shown as incomplete (not "No threats found"), with the
  reasons; file type and signature shown for flagged files.

### Added — release and quality
- **Intel macOS binary** (`warden-macos-x64`); Windows on ARM handled by the
  installer (x64 build under emulation).
- Releases carry a **Sigstore signature**, **SLSA build provenance** and
  **SBOMs** (SPDX + CycloneDX); release tags are protected. `docs/VERIFY.md`.
- `main` is protected by a ruleset (pull requests only; no force-push or
  deletion; code-owner review for the release pipeline, installers and
  dependency locks).
- Installers **fail closed** when the download cannot be verified, and accept
  options (install dir, version, no shortcuts, no PATH change, uninstall).
  Re-running upgrades in place; the previous binary is kept, restored
  automatically if the new one will not start, and available via
  `--rollback` / `-Rollback`. Download-then-inspect instructions are in the
  README and each script's header.
- CI: ruff, mypy (linux/win32/darwin), bandit, pip-audit, ShellCheck,
  PSScriptAnalyzer, coverage floor; Python 3.10–3.14; Linux x64/ARM64, Windows,
  macOS Apple Silicon and Intel.
- Property-based fuzz tests for every parser and state-file loader.
- New docs: threat model, privacy, rule packs, releasing.

### Changed
- **Exit code `2` now also covers incomplete coverage**: unreadable paths, a
  rule pack that fails its integrity check, and cancelled / timed-out scans —
  not only engine errors. Scripts that treat any non-zero code as "attention
  needed" are unaffected.
- Symlinks are reported and skipped (unless `follow_symlinks` is on) instead of
  being silently ignored; directory walks detect cycles.
- Dashboard job reports list only flagged or errored files (the full report is
  still saved to history).
- New dependency: `cryptography` (rule-pack signatures, quarantine encryption).

### Fixed
- A file or archive-member name containing Rich markup or terminal control
  characters could crash report rendering or inject escape sequences.
- Corrupted state files (schedule registry, quarantine index, history reports,
  reputation cache) holding unexpected JSON types could crash commands; all are
  now validated on load. Schedule entries are fully re-validated before they are
  handed to the OS scheduler.
- The dashboard's sweep ignored the "check hashes online" option.
- Quarantine/history IDs were truncated in narrow terminals.

### Not done (by choice)
- **No paid code signing or notarization.** Binaries remain unsigned for Windows
  SmartScreen / macOS Gatekeeper; verification is by checksum, Sigstore and
  provenance instead.

## [0.4.5] - 2026-09-28

### Added
- **The installers create a double-clickable "Warden" launcher** so non-technical
  users don't need a terminal: a Desktop + Start Menu shortcut on Windows (with
  the shield icon, opening the dashboard, console minimized), a `.desktop` entry
  on Linux, and a `Warden.command` on macOS.

### Changed
- Friendlier dashboard startup message in the console window ("Warden is running…
  keep this window open… close it when you're done").

## [0.4.4] - 2026-09-28

### Changed
- **Double-clicking the packaged Windows binary now opens the dashboard.**
  Previously a double-click just flashed a console window and closed (Warden is a
  CLI, so with no arguments it printed help and exited). When the exe is launched
  from Explorer with no arguments it now starts `warden gui`; run from a terminal
  (or with arguments) it still behaves as a normal CLI. On an error it keeps the
  window open so the message is readable.

## [0.4.3] - 2026-09-28

### Supply chain
- **Pinned all third-party GitHub Actions to commit SHAs** (checkout, setup-python,
  upload/download-artifact, action-gh-release) so a moved tag can't inject code.
- **Hash-locked, version-pinned build dependencies** in `requirements-release.txt`
  (a universal `uv pip compile --generate-hashes` lock covering all four target
  platforms). The release workflow installs with `pip install --require-hashes`
  then `pip install --no-deps .`, so a compromised or broken upstream dependency
  release can't enter a published binary.

## [0.4.2] - 2026-09-27

Second adversarial code-review pass — the issues that survived the first review.

### Security
- **Executable-hijack fix:** PowerShell (signature checks) and `schtasks` are now
  invoked by absolute system path, so a `powershell.exe`/`schtasks.exe` planted in
  the working directory can't be run instead (a conditional local RCE the first
  pass left open by fixing only argument injection).
- **Quarantine TOCTOU closed:** the file is hashed **as it is copied** and the
  operation aborts unless those bytes match the scan hash — the stored copy
  provably corresponds to the detection. Quarantine now **fails closed** when the
  scan hash is missing instead of proceeding unvalidated.
- **Concurrency:** quarantine index and schedule registry updates are serialized
  with a cross-platform file lock, so concurrent operations can't lose each
  other's update.

### Correctness
- Engine **load** failures (e.g. a YARA ruleset that won't compile) now mark the
  scan degraded (`warnings`, exit 2) instead of silently reducing coverage.
- **System sweep** now extracts interpreter-hosted payloads (`wscript evil.vbs`,
  `rundll32 evil.dll,Run`, `powershell -File …`) instead of only the signed
  interpreter — closing a class of missed script/DLL persistence.
- Dashboard **`min_severity`** is now validated (400 on invalid) and actually
  applied as the client-side result filter.
- Scheduled scans pass the target after `--` and as an absolute path (no CLI
  arg-injection, no wrong-CWD resolution); `schedule remove` cleans orphaned OS
  tasks.

### Reliability / performance
- Content-skipped files (media/VM images) are no longer fully hashed.
- Malformed `Content-Length` → clean 400; string booleans in config are coerced.

### Supply chain
- Releases now publish `SHA256SUMS`; the one-line installers verify the download
  against it before installing.

## [0.4.1] - 2026-09-27

### Added
- **ARM64 Linux binaries** (`warden-linux-arm64`) built on GitHub's ARM runners
  and published to Releases; `install.sh` now serves them for aarch64. CI also
  runs on ARM64 Linux.

### Removed
- Dropped the "signed binaries" roadmap item (code-signing certificates are a
  paid service and out of scope for this project).

## [0.4.0] - 2026-09-27

Security & reliability hardening from a full code review. No breaking changes to
the CLI surface; new exit code `2` means "a file could not be fully scanned."

### Security
- **Fixed a PowerShell command injection** in the system sweep: a crafted
  filename (e.g. in Downloads/Temp) could execute code during `warden sweep`.
  The path is now passed via an environment variable, never interpolated.
- **Fixed a crontab command injection** in the scheduler: schedule target/name
  are now shell-quoted and strictly validated (also blocks Windows task-namespace
  traversal and cron-line injection via newlines).
- **Hardened the dashboard:** `Host`-header validation (blocks DNS rebinding),
  constant-time token compare, 1 MiB body cap, concurrent-job cap, strict
  history-id validation, robust static-path containment, and quarantine by
  server-side `{job,index}` handle instead of a client-supplied path (removes an
  arbitrary-file-deletion vector).
- **Config secrets:** `~/.warden` and `config.json` (which holds the VirusTotal
  key) are created owner-only (0o700/0o600) on POSIX.

### Reliability / correctness
- **Detection now fails safe:** an engine that errors marks the file `unknown`
  (never `clean`); ClamAV exit code 2 is treated as an error, not clean; scans
  exit non-zero when a file couldn't be fully scanned.
- **Durable quarantine:** neutralized copy is fsync'd and the original removed
  last; the file is re-validated (hash/symlink) before removal; restore refuses
  to overwrite or follow symlinks; a corrupt index rebuilds from sidecars.
- **Atomic writes** (temp + fsync + rename) for config, quarantine index,
  schedules, history, and the reputation cache; malformed config no longer
  crashes Warden; reputation cache entries expire so stale negatives can't mask
  new malware.
- Content and hash now come from a single consistent read for in-memory files.

### Performance
- Bounded pefile parsing and script-token scanning on large files.

## [0.3.3] - 2026-09-27

### Added
- Overview **empty state**: before the first scan, the dashboard shows a shield
  illustration, a short intro, and one-click actions instead of blank cards.

### Changed
- Regenerated screenshots and the screenshot script's demo path to use a neutral
  `C:\Users\Public\WardenDemo` location (no personal username in public images).

## [0.3.2] - 2026-09-27

### Changed
- **Redesigned dashboard** into a proper app shell: a persistent sidebar with
  icon navigation, an **Overview** landing page with stat cards (engines active,
  scans run, threats, quarantined) and a recent-activity feed, and quick-action
  tiles. Everything is now card-based with clear dividers and visual hierarchy
  instead of a single centered form. Fully responsive (sidebar collapses to a
  top bar on small screens) and still WCAG 2.1 AA. Refreshed screenshots.

## [0.3.1] - 2026-09-27

### Added
- `warden config` command group to view and change settings without hand-editing
  JSON: `show`, `get` (`--reveal`), `set`, `unset`, `path`, and `set-vt-key`
  (hidden prompt so the key stays out of shell history; enables online lookups
  by default). Secret values are masked in output.

## [0.3.0] - 2026-09-27

### Added
- **Opt-in online hash reputation.** `warden lookup <file|hash>` checks a single
  file or hash; `--online` enriches any scan or sweep. Two providers, chosen
  automatically: Team Cymru's Malware Hash Registry (keyless, over DNS-over-HTTPS)
  and VirusTotal (optional free API key via `WARDEN_VT_API_KEY` or config).
  Results are cached in `~/.warden/cache/`; every lookup is off by default and
  sends only a hash, never the file.
- Dashboard scan form gained an "Check hashes online" opt-in toggle.
- `ScanContext` now computes SHA-1 alongside SHA-256 in a single pass.

### Changed
- Enabled GitHub Discussions.

## [0.2.0] - 2026-09-27

### Added
- Brand identity: shield logo, app icon on the Windows binary, favicon and
  logo in the dashboard, and a dashboard footer showing the version.
- One-line installers for Windows (`install.ps1`) and Linux/macOS (`install.sh`)
  that fetch the right binary from the latest release.
- Community health files: Contributing guide, Security policy, Code of Conduct,
  issue/PR templates, and this changelog.
- Documentation: screenshots and an overhauled README.

### Changed
- Default branch renamed from `master` to `main`.
- Normalized line endings across the repo via `.gitattributes`.

## [0.1.0] - 2026-09-27

### Added
- On-demand scanning of files and folders with four engines: YARA (yara-x),
  structural heuristics, local SHA-256 hash reputation, and optional ClamAV.
- Safe, reversible quarantine (XOR-neutralized storage; never hard-deletes
  without confirmation).
- System sweep of autoruns, running processes, scheduled tasks, Temp, and
  Downloads, with an unsigned-executable-in-writable-location heuristic.
- Scheduled scans via Windows Task Scheduler / Unix crontab, plus saved scan
  history.
- Accessible web dashboard (`warden gui`) — WCAG 2.1 AA, light/dark/system theme.
- Standalone Windows/Linux/macOS binaries published to GitHub Releases via CI.

[Unreleased]: https://github.com/ForrestLasiter/warden/compare/v0.9.0...HEAD
[0.9.0]: https://github.com/ForrestLasiter/warden/compare/v0.8.0...v0.9.0
[0.8.0]: https://github.com/ForrestLasiter/warden/compare/v0.7.0...v0.8.0
[0.7.0]: https://github.com/ForrestLasiter/warden/compare/v0.6.0...v0.7.0
[0.6.0]: https://github.com/ForrestLasiter/warden/compare/v0.5.1...v0.6.0
[0.5.1]: https://github.com/ForrestLasiter/warden/compare/v0.5.0...v0.5.1
[0.5.0]: https://github.com/ForrestLasiter/warden/compare/v0.4.5...v0.5.0
[0.4.5]: https://github.com/ForrestLasiter/warden/compare/v0.4.4...v0.4.5
[0.4.4]: https://github.com/ForrestLasiter/warden/compare/v0.4.3...v0.4.4
[0.4.3]: https://github.com/ForrestLasiter/warden/compare/v0.4.2...v0.4.3
[0.4.2]: https://github.com/ForrestLasiter/warden/compare/v0.4.1...v0.4.2
[0.4.1]: https://github.com/ForrestLasiter/warden/compare/v0.4.0...v0.4.1
[0.4.0]: https://github.com/ForrestLasiter/warden/compare/v0.3.3...v0.4.0
[0.3.3]: https://github.com/ForrestLasiter/warden/compare/v0.3.2...v0.3.3
[0.3.2]: https://github.com/ForrestLasiter/warden/compare/v0.3.1...v0.3.2
[0.3.1]: https://github.com/ForrestLasiter/warden/compare/v0.3.0...v0.3.1
[0.3.0]: https://github.com/ForrestLasiter/warden/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/ForrestLasiter/warden/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/ForrestLasiter/warden/releases/tag/v0.1.0
