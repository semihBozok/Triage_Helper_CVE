import re
from dataclasses import dataclass
from packaging.version import Version


@dataclass
class Finding:
    product: str
    detected_version: str
    status: str
    reason: str


OPENSSL_FIXED = {
    "3.0": Version("3.0.21"),
    "3.4": Version("3.4.6"),
    "3.5": Version("3.5.7"),
    "3.6": Version("3.6.3"),
    "4.0": Version("4.0.1"),
}


def extract_openssl_versions(text: str) -> list[str]:
    pattern = r"OpenSSL\s+(\d+\.\d+\.\d+[a-z]*)"
    return re.findall(pattern, text, flags=re.IGNORECASE)


def classify_openssl_version(version: str) -> Finding:
    parsed = Version(version)
    family = f"{parsed.major}.{parsed.minor}"

    if family not in OPENSSL_FIXED:
        return Finding(
            product="OpenSSL",
            detected_version=version,
            status="unknown",
            reason=f"No rule configured for OpenSSL family {family}.",
        )

    fixed = OPENSSL_FIXED[family]

    if parsed < fixed:
        return Finding(
            product="OpenSSL",
            detected_version=version,
            status="affected",
            reason=f"Detected {version}; fixed version for {family}.x is {fixed}.",
        )

    return Finding(
        product="OpenSSL",
        detected_version=version,
        status="not_affected",
        reason=f"Detected {version}; meets fixed version {fixed} for {family}.x.",
    )