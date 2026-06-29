from pathlib import Path
import typer
from rich.console import Console
from rich.table import Table

from vuln_triage.rules import extract_openssl_versions, classify_openssl_version

app = typer.Typer()
console = Console()


@app.command()
def scan(file: Path):
    """Scan a text file for OpenSSL versions and classify exposure."""
    if not file.exists():
        raise typer.BadParameter(f"File not found: {file}")

    text = file.read_text(encoding="utf-8", errors="ignore")
    versions = extract_openssl_versions(text)

    table = Table(title="CVE Triage Results")
    table.add_column("Product")
    table.add_column("Version")
    table.add_column("Status")
    table.add_column("Reason")

    if not versions:
        table.add_row("OpenSSL", "unknown", "unknown", "No OpenSSL version string found.")

    for version in versions:
        finding = classify_openssl_version(version)
        table.add_row(
            finding.product,
            finding.detected_version,
            finding.status,
            finding.reason,
        )

    console.print(table)


if __name__ == "__main__":
    app()