"""Post-quantum hardening: hybrid Ed25519 + ML-DSA-65 rule-pack signatures,
the classical-signature policy, and the TLS / readiness reporting."""

from __future__ import annotations

import base64
import json

import pytest
from typer.testing import CliRunner

from warden import pqc, rulepacks
from warden.cli import app
from warden.config import Config
from warden.rulepacks import CLASSICAL, HYBRID, RulePackError, RulePackManager

runner = CliRunner()
RULE = 'rule PQ_Marker { strings: $a = "warden-pq-marker" condition: $a }\n'


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode()


@pytest.fixture()
def pack(tmp_path) -> bytes:
    src = tmp_path / "src"
    src.mkdir()
    (src / "r.yar").write_text(RULE)
    return rulepacks.build_pack(src, "corp", 1)


def _mgr(tmp_path, **cfg) -> RulePackManager:
    c = Config(data_dir=tmp_path / "data")
    for k, v in cfg.items():
        setattr(c, k, v)
    return RulePackManager(c)


# -- keys -----------------------------------------------------------------
def test_new_keys_are_hybrid_by_default():
    priv, pub = rulepacks.generate_keypair()
    assert len(priv) == 64 and len(pub) == 32 + 1952
    assert rulepacks.key_algorithm(pub) == HYBRID
    cpriv, cpub = rulepacks.generate_keypair(hybrid=False)
    assert len(cpriv) == 32 and rulepacks.key_algorithm(cpub) == CLASSICAL
    with pytest.raises(RulePackError):
        rulepacks.key_algorithm(b"x" * 100)
    with pytest.raises(RulePackError):
        rulepacks._decode_key(_b64(b"x" * 100), "public key")
    with pytest.raises(RulePackError):
        rulepacks._decode_key(_b64(pub), "private key")           # a public key is not a private key


def test_hybrid_signature_round_trip(tmp_path, pack):
    priv, pub = rulepacks.generate_keypair()
    doc = json.loads(rulepacks.sign_pack(pack, priv))
    assert doc["algorithm"] == HYBRID and doc["key_id"] == rulepacks.key_id(pub)
    assert len(base64.b64decode(doc["ml_dsa_65"])) == 3309
    mgr = _mgr(tmp_path)
    mgr.trust(_b64(pub), "Corp")
    key = mgr.verify(pack, json.dumps(doc).encode())
    assert key["algorithm"] == HYBRID
    info = mgr.install(pack, json.dumps(doc).encode())
    assert info.algorithm == HYBRID


# -- attacks ----------------------------------------------------------------
def _hybrid_setup(tmp_path, pack):
    priv, pub = rulepacks.generate_keypair()
    mgr = _mgr(tmp_path)
    mgr.trust(_b64(pub))
    return mgr, priv, json.loads(rulepacks.sign_pack(pack, priv))


def test_stripping_the_post_quantum_half_is_refused(tmp_path, pack):
    """The 'quantum attacker' scenario: forge or keep Ed25519, drop ML-DSA."""
    mgr, priv, doc = _hybrid_setup(tmp_path, pack)
    stripped = {"algorithm": CLASSICAL, "key_id": doc["key_id"], "signature": doc["signature"]}
    with pytest.raises(RulePackError):
        mgr.verify(pack, json.dumps(stripped).encode())
    no_ml = {k: v for k, v in doc.items() if k != "ml_dsa_65"}
    with pytest.raises(RulePackError):
        mgr.verify(pack, json.dumps(no_ml).encode())
    # Even a *valid* classical signature by the same Ed25519 key is not enough.
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    ed = Ed25519PrivateKey.from_private_bytes(priv[:32])
    classical = {"algorithm": CLASSICAL, "key_id": doc["key_id"],
                 "signature": _b64(ed.sign(rulepacks._DOMAIN + pack))}
    with pytest.raises(RulePackError):
        mgr.verify(pack, json.dumps(classical).encode())


@pytest.mark.parametrize("field", ["signature", "ml_dsa_65"])
def test_either_half_being_wrong_is_refused(tmp_path, pack, field):
    mgr, _priv, doc = _hybrid_setup(tmp_path, pack)
    raw = bytearray(base64.b64decode(doc[field]))
    raw[7] ^= 0x01
    with pytest.raises(RulePackError):
        mgr.verify(pack, json.dumps({**doc, field: _b64(bytes(raw))}).encode())


def test_halves_from_different_keys_are_refused(tmp_path, pack):
    mgr, _priv, doc = _hybrid_setup(tmp_path, pack)
    other = json.loads(rulepacks.sign_pack(pack, rulepacks.generate_keypair()[0]))
    with pytest.raises(RulePackError):
        mgr.verify(pack, json.dumps({**doc, "ml_dsa_65": other["ml_dsa_65"]}).encode())
    with pytest.raises(RulePackError):
        mgr.verify(pack, json.dumps({**doc, "signature": other["signature"]}).encode())


def test_signature_is_bound_to_the_pack(tmp_path, pack):
    mgr, _priv, doc = _hybrid_setup(tmp_path, pack)
    with pytest.raises(RulePackError):
        mgr.verify(pack + b"\x00", json.dumps(doc).encode())


def test_ml_dsa_context_is_enforced(tmp_path, pack):
    """An ML-DSA signature made for another purpose (no/different context)
    does not count, even over the same bytes."""
    mgr, priv, doc = _hybrid_setup(tmp_path, pack)
    from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey
    ml = MLDSA65PrivateKey.from_seed_bytes(priv[32:])
    for ctx in (None, b"something-else"):
        sig = ml.sign(rulepacks._DOMAIN_V2 + pack, ctx) if ctx else ml.sign(rulepacks._DOMAIN_V2 + pack)
        with pytest.raises(RulePackError):
            mgr.verify(pack, json.dumps({**doc, "ml_dsa_65": _b64(sig)}).encode())


# -- classical keys and the policy switch -----------------------------------
def test_classical_keys_still_work_by_default(tmp_path, pack):
    cpriv, cpub = rulepacks.generate_keypair(hybrid=False)
    mgr = _mgr(tmp_path)
    mgr.trust(_b64(cpub))
    info = mgr.install(pack, rulepacks.sign_pack(pack, cpriv))
    assert info.algorithm == CLASSICAL
    # A classical key cannot be "upgraded" by a hybrid-labelled document.
    hybrid_doc = json.loads(rulepacks.sign_pack(pack, rulepacks.generate_keypair()[0]))
    hybrid_doc["key_id"] = rulepacks.key_id(cpub)
    with pytest.raises(RulePackError):
        mgr.verify(pack, json.dumps(hybrid_doc).encode())


def test_require_pq_signatures_refuses_classical(tmp_path, pack):
    cpriv, cpub = rulepacks.generate_keypair(hybrid=False)
    lenient = _mgr(tmp_path)
    lenient.trust(_b64(cpub))                         # trusted before the policy was turned on
    strict = _mgr(tmp_path, require_pq_signatures=True)
    with pytest.raises(RulePackError, match="hybrid signature is required"):
        strict.verify(pack, rulepacks.sign_pack(pack, cpriv))
    with pytest.raises(RulePackError, match="only post-quantum hybrid keys"):
        strict.trust(_b64(rulepacks.generate_keypair(hybrid=False)[1]))
    hpriv, hpub = rulepacks.generate_keypair()
    strict.trust(_b64(hpub))
    assert strict.verify(pack, rulepacks.sign_pack(pack, hpriv))["algorithm"] == HYBRID


def test_old_classical_signature_files_still_verify(tmp_path, pack):
    """A .sig written by Warden 0.5/0.6 (ed25519 over the v1 domain)."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    ed = Ed25519PrivateKey.generate()
    pub = ed.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    old_doc = json.dumps({"algorithm": "ed25519", "key_id": rulepacks.key_id(pub),
                          "signature": _b64(ed.sign(b"warden-rulepack-v1\n" + pack))}, indent=2).encode()
    mgr = _mgr(tmp_path)
    mgr.trust(_b64(pub))
    assert mgr.verify(pack, old_doc)["algorithm"] == CLASSICAL


# -- reporting ----------------------------------------------------------------
def test_tls_status_shape():
    st = pqc.tls_status()
    assert set(st) == {"openssl", "post_quantum_capable", "group", "summary"}
    assert isinstance(st["post_quantum_capable"], bool)
    assert (st["group"] == "X25519MLKEM768") == st["post_quantum_capable"]


def test_tls_status_reflects_openssl_version(monkeypatch):
    monkeypatch.setattr(pqc.ssl, "OPENSSL_VERSION_INFO", (3, 0, 13, 0, 15))
    monkeypatch.setattr(pqc.ssl, "OPENSSL_VERSION", "OpenSSL 3.0.13")
    assert pqc.tls_status()["post_quantum_capable"] is False
    monkeypatch.setattr(pqc.ssl, "OPENSSL_VERSION_INFO", (3, 5, 0, 0, 15))
    assert pqc.tls_status()["post_quantum_capable"] is True


def test_readiness_flags_classical_trust(tmp_path):
    cfg = Config(data_dir=tmp_path / "data")
    assert pqc.readiness(cfg)["status"] == "ok"
    RulePackManager(cfg).trust(_b64(rulepacks.generate_keypair(hybrid=False)[1]))
    r = pqc.readiness(cfg)
    assert r["status"] == "attention" and "classical" in r["detail"] and "keygen" in r["advice"]


def test_cli_hybrid_flow(home, tmp_path):
    src = tmp_path / "src"
    src.mkdir()
    (src / "r.yar").write_text(RULE)
    keys = tmp_path / "k"
    keys.mkdir()
    out = runner.invoke(app, ["rules", "keygen", "corp", "--out", str(keys)]).output
    assert "post-quantum hybrid" in out
    pack_path = tmp_path / "corp-1.wrp"
    assert runner.invoke(app, ["rules", "build", str(src), "--name", "corp", "--version", "1",
                               "--key", str(keys / "corp.key"), "--out", str(pack_path)]).exit_code == 0
    assert runner.invoke(app, ["rules", "trust", str(keys / "corp.pub"), "--name", "Corp"]).exit_code == 0
    res = runner.invoke(app, ["rules", "verify", str(pack_path)])
    assert res.exit_code == 0 and "ML-DSA-65" in res.output
    assert "post-quantum hybrid" in runner.invoke(app, ["rules", "keys"]).output
    assert runner.invoke(app, ["rules", "install", str(pack_path)]).exit_code == 0
    assert "post-quantum" in runner.invoke(app, ["rules", "list"]).output

    # Trusting a classical key works but warns.
    c_pub = tmp_path / "old.pub"
    c_pub.write_text(_b64(rulepacks.generate_keypair(hybrid=False)[1]))
    res = runner.invoke(app, ["rules", "trust", str(c_pub)])
    assert res.exit_code == 0 and "classical Ed25519 key" in res.output

    assert runner.invoke(app, ["config", "set", "require_pq_signatures", "true"]).exit_code == 0
    res = runner.invoke(app, ["rules", "trust", str(c_pub)])
    assert res.exit_code == 2 and "hybrid" in res.output


def test_status_and_posture_report_post_quantum(home, monkeypatch):
    from warden import scheduler
    monkeypatch.setattr(scheduler, "_win_list_tasks", lambda: [])
    monkeypatch.setattr(scheduler, "_cron_current", lambda: ("", None))
    assert "HTTPS key exchange" in runner.invoke(app, ["status"]).output
    rep = json.loads(runner.invoke(app, ["posture", "--json"]).output)
    pq = next(c for c in rep["checks"] if c["id"] == "post_quantum")
    assert "AES-256" in pq["detail"] and "ML-DSA-65" in pq["detail"]
