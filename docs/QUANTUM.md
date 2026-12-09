# Post-quantum readiness

A large enough quantum computer would break the public-key cryptography in wide
use today: RSA and elliptic curves (ECDH, ECDSA, Ed25519), using Shor's
algorithm. Symmetric ciphers and hashes are only weakened (Grover's algorithm
roughly halves their effective strength), so AES-256 and SHA-256 remain sound.
No such computer exists yet. The two risks worth preparing for now are:

- **Forgery later.** Once signatures can be forged, whoever controls a
  scanner's updates decides what it calls clean.
- **Harvest now, decrypt later.** Encrypted traffic recorded today can be
  decrypted once the key exchange can be broken.

This page lists every place Warden uses cryptography and what a quantum
computer would do to it. `warden posture` reports the same thing for your
installation ("Post-quantum readiness"), and `warden status` shows the HTTPS
key exchange.

## Inventory

| Where | Algorithm | Quantum impact | Status |
| --- | --- | --- | --- |
| Rule-pack signatures (new keys) | **Ed25519 + ML-DSA-65** (FIPS 204), both required | Secure while either holds | **Post-quantum** |
| Rule-pack signatures (keys from 0.5–0.6) | Ed25519 | Forgeable | Accepted unless `require_pq_signatures` is on; flagged by `posture` |
| HTTPS (opt-in hash lookups, rule packs from a URL) | TLS 1.3, **X25519 + ML-KEM-768** (FIPS 203) when both sides support it | Secure while either holds | **Post-quantum** with OpenSSL 3.5+ — see below |
| Quarantine encryption | AES-256-GCM, per-file key from HKDF-SHA256 | ~128-bit security | Quantum-resistant |
| Export bundles | AES-256-GCM, key from scrypt (password) | ~128-bit security; the password is the weak point, as before | Quantum-resistant |
| Audit trail | SHA-256 hash chain | Collision resistance unaffected in practice | Quantum-resistant |
| File hashes | SHA-256 (SHA-1 only as a Team Cymru lookup key, never for security) | — | Not a security boundary |
| Dashboard | Random 192-bit token, constant-time compare, localhost only | — | Not affected |
| Release signatures | Sigstore (ECDSA P-256), SLSA provenance, SHA-256 checksums | Signatures forgeable | **Classical** — see below |

## Rule-pack signatures

`warden rules keygen` makes a **hybrid** key: an Ed25519 key and an ML-DSA-65
key together. Packs signed with it carry both signatures, over the same bytes,
and a hybrid key accepts a pack only if **both** verify. An attacker therefore
has to break the classical *and* the post-quantum scheme; if a flaw is found in
the newer ML-DSA, Ed25519 still protects you, and the reverse.

Downgrade protections:

- A hybrid key never accepts an Ed25519-only signature, so the post-quantum
  half cannot be stripped off.
- Hybrid and classical signatures sign different domain strings
  (`warden-rulepack-v2` / `-v1`), and ML-DSA uses a context string, so a
  signature cannot be moved between formats or purposes.
- `warden config set require_pq_signatures true` refuses classical signatures
  and classical keys outright. Turn it on once every key you trust is hybrid
  (`warden rules keys` shows the type of each).

Moving from a classical key: make a new key with `warden rules keygen`, have
users `warden rules trust` the new `.pub`, sign new packs with it, then
`warden rules untrust` the old key.

Formats are in [RULE_PACKS.md](RULE_PACKS.md#format).

## HTTPS key exchange

Warden's network use is opt-in: online hash lookups (Team Cymru over Cloudflare
DNS-over-HTTPS, and VirusTotal if you configure a key) and installing a rule
pack from a URL. Python's TLS comes from OpenSSL. **OpenSSL 3.5 and newer offer
the hybrid X25519MLKEM768 key exchange first**, and Cloudflare and VirusTotal
both accept it (checked December 2026), so those lookups are protected against
harvest-now-decrypt-later.

| Build | OpenSSL | HTTPS key exchange |
| --- | --- | --- |
| Windows release binary | 3.5 (bundled) | Hybrid post-quantum |
| macOS release binaries (Apple Silicon and Intel) | 3.5 (bundled) | Hybrid post-quantum |
| Linux x64 release binary | 3.5 (bundled from the build system) | Hybrid post-quantum |
| Linux arm64 release binary | 3.0 (the arm64 build system's) | Classical X25519 — will follow when that build system moves to OpenSSL 3.5 |
| `pip install` | whatever your Python uses | `warden status` tells you |

Python does not report which key exchange a given connection used, so
`warden status` reports what the runtime is *capable* of; the server has to
support it too. Offline mode (`--offline`) avoids the question entirely.

## Release signatures

Releases are signed with Sigstore (cosign, ECDSA P-256) and carry SLSA build
provenance. Both are classical. Sigstore has no post-quantum signing yet; when
it does, Warden will adopt it. The SHA-256 checksums (`SHA256SUMS`) are not
affected, but they only help if you obtained them from a trusted place.

## Standards

The algorithms are the NIST post-quantum standards: **ML-DSA** (FIPS 204) and
**ML-KEM** (FIPS 203). Hybrid use follows the transition approach of NIST IR
8547, which plans to deprecate classical public-key algorithms after 2030 and
disallow them after 2035. Warden is **not** FIPS 140-3 validated and does not
claim CNSA 2.0 compliance (CNSA 2.0 calls for ML-DSA-87 and ML-KEM-1024, and is
for US national-security systems); see [COMPLIANCE.md](COMPLIANCE.md).
