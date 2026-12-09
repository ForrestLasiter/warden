# Releasing Warden

For maintainers. A release is a version tag; everything else is automated by
`.github/workflows/release.yml`.

## 1. Before tagging

1. **Version** — bump it in both places (they must match):
   - `warden/__init__.py` → `__version__`
   - `pyproject.toml` → `[project] version`
2. **Changelog** — move the `Unreleased` notes in `CHANGELOG.md` under a new
   `## [x.y.z] - YYYY-MM-DD` heading.
3. **Dependencies changed?** Regenerate the hash-locked build requirements:
   ```bash
   uv pip compile --universal --generate-hashes --no-annotate \
       requirements-release.in -o requirements-release.txt
   pip-audit --require-hashes --disable-pip -r requirements-release.txt
   ```
4. **User interface changed?** Run the accessibility audit and regenerate the
   README screenshots (`packaging/a11y_audit.py`, `packaging/make_screenshots.py`),
   and update the version and date at the top of `docs/ACCESSIBILITY.md`.
5. **Checks** — the same ones CI runs:
   ```bash
   pip install -e ".[dev]"
   ruff check .
   mypy --platform linux warden && mypy --platform win32 warden && mypy --platform darwin warden
   bandit -q -r warden -c pyproject.toml
   pytest -q --cov --cov-fail-under=70
   shellcheck scripts/*.sh
   pwsh -c "Invoke-ScriptAnalyzer -Path scripts -Recurse -Settings scripts/PSScriptAnalyzerSettings.psd1"
   ```
6. **Rehearse the release build** on the branch (no publishing):
   `gh workflow run release.yml --ref <branch>`, and wait for all five platforms.
7. Merge to `main` through a pull request with CI green on every platform.

`main` is protected by a repository ruleset: no direct pushes, no force pushes,
no deletion, and any pull request touching a path in `.github/CODEOWNERS` (the
workflows, installers, packaging, dependency locks, release docs) needs a
code-owner review. GitHub does not let an author approve their own pull request,
so while there is a single maintainer those merges use the repository-admin
bypass ("Merge without waiting for requirements", or `gh pr merge --admin`) —
which is recorded in the pull request. With a second maintainer the review is
enforced for real. The rulesets live under *Settings → Rules → Rulesets*.

## 2. Tag

```bash
git switch main && git pull
git tag -a v0.7.0 -m "Warden 0.7.0"
git push origin v0.7.0
```

Release tags (`v*`) are protected by a repository ruleset: they cannot be moved
or deleted once pushed. A bad release is fixed by a new patch version, never by
re-tagging.

## 3. What the workflow produces

| Asset | Built on |
| --- | --- |
| `warden-windows-x64.exe` | `windows-latest` |
| `warden-linux-x64` | `ubuntu-latest` |
| `warden-linux-arm64` | `ubuntu-24.04-arm` |
| `warden-macos-arm64` | `macos-latest` (Apple Silicon) |
| `warden-macos-x64` | `macos-15-intel` |
| `SHA256SUMS`, `SHA256SUMS.sigstore.json` | checksums + Sigstore keyless signature bundle (up to 0.7.0: `.sig` + `.pem`) |
| `warden.spdx.json`, `warden.cdx.json` | SBOMs |

**Publishing is all-or-nothing.** Build jobs only upload workflow artifacts. A
single final job attaches the binaries, checksums, signature and SBOMs to the
release, and it runs only if *every* platform built and passed its smoke test.
If one platform fails, nothing is published - fix it and tag the next patch
version. (v0.5.0 predates this and was left half-published; see the changelog.)

To rehearse a release without publishing, run the workflow by hand on a branch:
`gh workflow run release.yml --ref <branch>` builds and smoke-tests all five
binaries and skips the publish job.

Each binary also carries the **license notices** of everything bundled in it,
generated during the build from that platform's installed packages
(`warden licenses --full`). Bundling them is a condition of those licenses - if
you add a dependency whose wheel ships no license file, add its text under
`warden/licenses/<name>.txt` (see `yara-x.txt`); `tests/test_audit_compliance.py`
fails if any shipped dependency has no license text.

Each build installs dependencies with `pip install --require-hashes`, runs
PyInstaller, and **smoke-tests the binary** (version, engine status, offline
privacy report, key generation — which proves the crypto library is bundled —
self-inspection, and a clean scan) before it is uploaded. SLSA build provenance
is attested for every binary. All third-party Actions are pinned to commit SHAs.

## 4. After the workflow finishes

1. Verify the release as a user would:
   ```bash
   gh release download v0.7.0 --dir /tmp/warden-0.7.0
   scripts/verify-release.sh /tmp/warden-0.7.0
   ```
   (see [VERIFY.md](VERIFY.md) for what it checks).
2. Run each installer on a clean machine/VM if the installer changed:
   - Windows: `irm …/install.ps1 | iex`, then double-click the Desktop shortcut.
   - Linux/macOS: `curl -fsSL …/install.sh | sh`, then `warden version`.
3. Edit the GitHub Release notes (paste the changelog section).

## 5. Platform notes

- **No paid code signing.** Binaries are not Authenticode-signed and not
  Apple-notarized. Windows SmartScreen shows "unrecognized app" and macOS
  Gatekeeper blocks the first launch (right-click → Open, or
  `xattr -d com.apple.quarantine warden`). The README says so; integrity is
  provided by the checksum, the Sigstore signature and provenance instead.
- **Intel macOS is built differently.** `cryptography` no longer publishes an
  Intel-macOS wheel, so on that runner pip compiles it from the hash-locked
  source distribution and links it **statically** against the runner's Homebrew
  OpenSSL (the build log prints the version). That one component is therefore
  not as tightly pinned as the rest: the OpenSSL version and the Rust build
  tooling come from the runner image. Do not "fix" this by pinning an older
  `cryptography` for Intel - 48.x, the last with Intel wheels, has known
  vulnerabilities. If upstream support erodes further, drop the Intel binary.
- **Windows on ARM** uses the x64 build under emulation (`yara-x` publishes no
  Windows ARM64 wheel). The installer says so when it detects ARM64.
- **Other platforms** (32-bit, musl/Alpine, BSD): run from source —
  `pip install .` needs a `yara-x` wheel or a Rust toolchain.

## 6. If a release is bad

1. Mark the GitHub Release as a pre-release (or delete the *release*, not the
   tag) so `releases/latest` stops serving it to the installers.
2. Fix forward: publish `x.y.(z+1)`.
3. If the problem is a security issue, publish a GitHub Security Advisory.
