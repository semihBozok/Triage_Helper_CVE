from vuln_triage.rules import extract_openssl_versions, classify_openssl_version


def test_extract_openssl_versions():
    text = "OpenSSL 3.0.20 10 Feb 2026\nOpenSSL 3.0.21 09 Jun 2026"
    assert extract_openssl_versions(text) == ["3.0.20", "3.0.21"]


def test_affected_openssl_3020():
    finding = classify_openssl_version("3.0.20")
    assert finding.status == "affected"


def test_not_affected_openssl_3021():
    finding = classify_openssl_version("3.0.21")
    assert finding.status == "not_affected"


def test_unknown_family():
    finding = classify_openssl_version("1.1.1")
    assert finding.status == "unknown"