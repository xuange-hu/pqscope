import json
import subprocess
import sys

from pqscope import ALGS, render_text, scan_path, scan_text


CODE = """from cryptography.hazmat.primitives.asymmetric import rsa
key = rsa.generate_private_key(key_size=2048)
# root signing key for long-term TLS server
sig = private_key.sign(data, ec.ECDSA(hashes.SHA256()))
"""


def test_alg_rules_unique_and_mapped():
    ids = [a.id for a in ALGS]
    assert len(ids) == len(set(ids))
    assert all("FIPS" in a.nist and a.replacement for a in ALGS)


def test_scan_text_detects_ecc_and_rsa():
    fs = scan_text(CODE, "tls.py")
    names = {f.algorithm for f in fs}
    assert "RSA" in names and "ECDSA/ECC" in names


def test_exposure_amplified_by_long_lived_key():
    plain = scan_text("key = RSA.generate(2048)", "a.py")
    amplified = scan_text("root signing key RSA.generate(2048) for TLS", "a.py")
    assert max(f.exposure for f in amplified) > max(f.exposure for f in plain)


def test_priority_monotonic_with_exposure():
    fs = scan_text(CODE, "tls.py")
    rank = {"low": 0, "medium": 1, "high": 2, "critical": 3}
    ordered = sorted(fs, key=lambda f: f.exposure)
    assert all(rank[ordered[i].priority] <= rank[ordered[i + 1].priority]
               for i in range(len(ordered) - 1))


def test_scan_path_and_agility(tmp_path):
    (tmp_path / "tls.py").write_text(CODE, encoding="utf-8")
    report = scan_path(str(tmp_path))
    assert report.files_scanned == 1
    assert report.findings
    assert 0 <= report.agility_score < 100


def test_clean_dir_full_agility_and_note(tmp_path):
    (tmp_path / "app.py").write_text("print('hello')\n", encoding="utf-8")
    report = scan_path(str(tmp_path))
    assert report.findings == []
    assert report.agility_score == 100
    assert "config-driven" in " ".join(report.notes)


def test_two_formats_same_conclusion(tmp_path):
    (tmp_path / "tls.py").write_text(CODE, encoding="utf-8")
    report = scan_path(str(tmp_path))
    data = report.as_dict()
    text = render_text(report)
    assert data["finding_count"] == len(report.findings)
    assert str(data["agility_score"]) in text
    for f in data["findings"]:
        assert f["rule"] in text and f["replacement"] in text


def test_cli_demo_formats(tmp_path):
    out = tmp_path / "demo"
    base = [sys.executable, "-m", "pqscope", "demo", "--dir", str(out)]
    t = subprocess.run(base + ["--format", "text"], capture_output=True, text=True)
    j = subprocess.run(base + ["--format", "json"], capture_output=True, text=True)
    assert t.returncode == j.returncode == 0
    payload = json.loads(j.stdout)
    assert payload["finding_count"] >= 3
    assert payload["agility_score"] < 100
