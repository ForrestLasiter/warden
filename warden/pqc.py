"""Post-quantum readiness: what Warden's cryptography can and cannot withstand.

A large enough quantum computer would break the public-key algorithms in wide
use today (RSA, elliptic curves: ECDH, ECDSA, Ed25519) via Shor's algorithm. It
would only weaken symmetric ciphers and hashes (Grover's algorithm roughly
halves their effective strength), so AES-256 and SHA-256 remain sound.

Two threats matter for a scanner:

* **Forged updates.** Whoever can forge a rule-pack signature decides what
  Warden calls clean. Rule packs are therefore signed with a hybrid of Ed25519
  and ML-DSA-65 (NIST FIPS 204); both must verify.
* **Harvest now, decrypt later.** Traffic recorded today could be decrypted once
  such a computer exists. Warden's only network use (opt-in hash lookups, rule
  packs from a URL) runs over TLS; with OpenSSL 3.5 or newer, TLS 1.3 offers the
  hybrid X25519 + ML-KEM-768 key exchange (NIST FIPS 203) first, and servers
  that support it - Cloudflare's resolver, used for the keyless lookups, does -
  negotiate it.

Everything stored on disk is protected with symmetric cryptography only
(AES-256-GCM, HKDF-SHA256, scrypt, SHA-256), which is already quantum-resistant
at these sizes. ``docs/QUANTUM.md`` has the full inventory.
"""

from __future__ import annotations

import ssl
from typing import Any

# The hybrid TLS group OpenSSL 3.5+ offers by default.
TLS_HYBRID_GROUP = "X25519MLKEM768"


def tls_status() -> dict[str, Any]:
    """Whether this runtime's TLS stack can negotiate hybrid post-quantum key
    exchange. (Python cannot report the group a given connection used, so this
    is about capability; the server must support it too.)"""
    version = ssl.OPENSSL_VERSION
    major, minor = ssl.OPENSSL_VERSION_INFO[:2]
    capable = (major, minor) >= (3, 5)
    if capable:
        summary = (f"post-quantum hybrid ({TLS_HYBRID_GROUP}) offered first - {version}; "
                   f"used whenever the server supports it")
    else:
        summary = f"classical only (X25519/ECDH) - {version} predates ML-KEM support (needs OpenSSL 3.5+)"
    return {"openssl": version, "post_quantum_capable": capable, "group": TLS_HYBRID_GROUP if capable else None,
            "summary": summary}


def signature_support() -> bool:
    """Whether ML-DSA (and so hybrid rule-pack signatures) is available."""
    try:
        from cryptography.hazmat.primitives.asymmetric import mldsa  # noqa: F401
    except Exception:  # noqa: BLE001
        return False
    return True


def readiness(cfg: Any) -> dict[str, str]:
    """One posture check summarising post-quantum readiness."""
    from .rulepacks import CLASSICAL, RulePackManager

    mgr = RulePackManager(cfg)
    classical_keys = [k["key_id"] for k in mgr.trusted_keys() if k["algorithm"] == CLASSICAL]
    classical_packs = [p.name for p in mgr.packs() if p.active and p.algorithm == CLASSICAL]
    tls = tls_status()
    parts = [
        "storage: AES-256-GCM / SHA-256 (quantum-resistant)",
        "rule-pack signatures: " + ("hybrid Ed25519 + ML-DSA-65 required" if cfg.require_pq_signatures
                                    else "hybrid Ed25519 + ML-DSA-65 by default, classical still accepted"),
        "HTTPS: " + ("hybrid X25519 + ML-KEM-768 available" if tls["post_quantum_capable"]
                     else f"classical only ({tls['openssl']})"),
    ]
    problems: list[str] = []
    advice: list[str] = []
    if not signature_support():
        problems.append("ML-DSA is unavailable in this build")
    if classical_keys:
        problems.append(f"{len(classical_keys)} trusted key(s) are classical Ed25519 only")
        advice.append("replace classical keys with hybrid ones (warden rules keygen), then "
                      "warden config set require_pq_signatures true")
    if classical_packs:
        problems.append(f"active pack(s) signed classically: {', '.join(classical_packs)}")
    if not tls["post_quantum_capable"] and (cfg.online_hash_lookup and not getattr(cfg, "offline", False)):
        problems.append("online lookups use classical TLS key exchange")
        advice.append("install a Warden build with OpenSSL 3.5+ (the release binaries have it), "
                      "or turn on offline mode")
    if not cfg.require_pq_signatures and not classical_keys:
        advice.append("to refuse classical signatures outright: warden config set require_pq_signatures true")
    detail = "; ".join(parts) + ("; " + "; ".join(problems) if problems else "")
    return {"status": "attention" if problems else "ok", "detail": detail, "advice": " - ".join(advice)}
