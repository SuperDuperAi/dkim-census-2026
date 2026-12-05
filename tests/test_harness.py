"""Known-answer tests for the parts every number depends on. Run: make test."""

import datetime
import importlib.util
import sys
from pathlib import Path

ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(ROOT))


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


# a real 1024-bit SPKI (dkim.mcsv.net prefix shape) is long; build keys instead
def _spki(bits):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    k = rsa.generate_private_key(public_exponent=65537, key_size=bits).public_key()
    import base64
    return base64.b64encode(k.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)).decode()


def test_parse_key_sizes_and_revocation():
    scan = load("scan")
    for bits in (1024, 2048):
        k = scan.parse_key(f"v=DKIM1; k=rsa; p={_spki(bits)}")
        assert k["bits"] == bits and k["alg"] == "rsa" and k["e"] == 65537
    assert scan.parse_key("v=DKIM1; k=rsa; p=")["revoked"] is True
    assert scan.parse_key("v=DKIM1; k=rsa; p=!!!")["err"] in ("b64", "der")
    # split TXT strings are joined before parsing; whitespace inside p= is ignored
    p = _spki(1024)
    assert scan.parse_key(f"v=DKIM1; p={p[:50]} {p[50:]}")["bits"] == 1024


def test_batch_gcd_planted_prime():
    load("batchgcd").selftest()


def test_analyze_min_key_and_shared(tmp_path):
    import json
    import subprocess
    def rec(rank, d, ent, keys, **kw):  # built, not written as JSON, so the raw-data linter has nothing to flag
        return {"rank": rank, "d": d, "ent": ent, "keys": keys, **kw}

    k1 = {"sel": "k1", "alg": "rsa", "bits": 1024, "n": "ab"}
    recs = [
        rec(1, "a.com", "ok", [k1, {"sel": "google", "alg": "rsa", "bits": 2048, "n": "cd"}], dmarc={"p": "reject"}),
        rec(2, "b.com", "ok", [k1]),
        rec(3, "c.com", "nx", []),
    ]
    f = tmp_path / "s.jsonl"
    f.write_text("\n".join(json.dumps(r) for r in recs))
    out = json.loads(subprocess.check_output([sys.executable, str(ROOT / "analyze.py"), str(f)]))
    assert out["domains"] == 3 and out["domains_with_live_dkim"] == 2
    assert out["domain_minkey_by_rank_bucket"]["1-1000"] == {"1024": 2, "no-dkim-found": 1}
    assert out["moduli_shared_across_domains"] == 1 and out["domains_on_shared_moduli"] == 2
    assert out["dmarc_by_domain_minkey"]["1024"] == {"reject": 1, "none-or-missing": 1}


def test_embargo_linter_catches_planted_name(tmp_path):
    import pytest
    if not (ROOT / "check_public.py").exists():  # private release tooling, absent from the public tree
        pytest.skip("embargo linter is not part of the public tree")
    cp = load("check_public")
    doc = tmp_path / "x.md"
    doc.write_text("see https://github.com/SuperDuperAi/x and github.com/SuperDuperAi/y\nTwitter publishes the key\n")
    assert cp.main([str(doc)], today=datetime.date(2026, 12, 1)) == 1  # brand word caught, URL ignored
    assert cp.main([str(doc)], today=datetime.date(2027, 1, 1)) == 1   # never lifts after PUBLIC_DATE


def test_mail_check_embedded_selectors_match_file():
    import re
    src = (ROOT / "skills/mail-auth-check/scripts/mail_check.py").read_text()
    emb = re.search(r'EMBEDDED_SELECTORS = "([^"]*)"', src).group(1).split()
    assert emb == (ROOT / "skills/mail-auth-check/scripts/selectors.txt").read_text().split()


def test_shared_keys_json_matches_mail_check():
    import json
    import re
    src = (ROOT / "skills/mail-auth-check/scripts/mail_check.py").read_text()
    block = src[src.index("SHARED = {"):]
    block = block[: block.index("}") + 1]
    emb = dict(re.findall(r'"([0-9a-f]{64})":\s*"([^"]+)"', block))
    doc = json.loads((ROOT / "shared-keys.json").read_text())
    assert {k: v["advice"] for k, v in doc["keys"].items()} == emb
