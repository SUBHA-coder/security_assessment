import csv
import io
from pathlib import Path
from typing import List
from core.models import Finding, ScannerResult
from modules.parser import BaseParser
from utils.command_runner import CommandRunner
from utils.logger import logger
from utils.helpers import clean_filename
from config import OUTPUT_DIR, NIKTO_PATH, SCAN_TIMEOUTS

class NiktoParser(BaseParser):
    """
    Parses Nikto CSV output format.
    Fields are typically: Target IP, Target Host, Target Port, OSVDB Link, CVE Reference, Description
    """

    def parse(self, file_content: str, target: str) -> List[Finding]:
        findings = []
        if not file_content.strip():
            return findings

        # Nikto CSV might contain headers or blank lines. Let's parse safely.
        f = io.StringIO(file_content.strip())
        reader = csv.reader(f)

        for row in reader:
            # Nikto output lines sometimes have fewer columns if truncated, or represent run stats
            # Valid vulnerability rows have at least 4-6 columns
            if len(row) < 4:
                continue
                
            # Skip CSV header if present (e.g. if fields match names)
            if "OSVDB" in row[3] or "description" in row[-1].lower() or "nikto" in row[0].lower():
                continue

            # Map values (safe extraction)
            ip_val = row[0].strip() if len(row) > 0 else ""
            host_val = row[1].strip() if len(row) > 1 else ""
            port_val = row[2].strip() if len(row) > 2 else ""
            osvdb_val = row[3].strip() if len(row) > 3 else ""
            
            cve_val = ""
            desc_val = ""
            
            if len(row) == 5:
                desc_val = row[4].strip()
            elif len(row) >= 6:
                cve_val = row[4].strip()
                desc_val = row[5].strip()
            else:
                desc_val = " ".join(row[4:])

            # Skip summary rows like "0 host(s) tested" or "Scan terminated" or empty rows
            if not desc_val or "tested" in desc_val.lower() or "terminated" in desc_val.lower() or "starting" in desc_val.lower():
                continue

            # Determine severity based on keyword matching
            severity = "LOW"
            desc_lower = desc_val.lower()
            if any(k in desc_lower for k in ["rce", "remote code execution", "sql injection", "sqli", "command execution"]):
                severity = "CRITICAL"
            elif any(k in desc_lower for k in ["xss", "cross site scripting", "vulnerable", "arbitrary file write", "lfi", "rfi"]):
                severity = "HIGH"
            elif any(k in desc_lower for k in ["information disclosure", "directory listing", "sensitive", "leak", "backup"]):
                severity = "MEDIUM"
            elif any(k in desc_lower for k in ["header missing", "config error", "x-frame-options", "hsts", "cookie"]):
                severity = "LOW"

            evidence = (
                f"Target IP: {ip_val}\n"
                f"Target Port: {port_val}\n"
                f"OSVDB ID: {osvdb_val or 'None'}\n"
                f"CVE Ref: {cve_val or 'None'}\n"
                f"Nikto Finding Raw Description:\n{desc_val}"
            )

            # Clean Title
            title = desc_val.split(".")[0][:100]  # First sentence or 100 chars
            if len(title) < 15:
                title = f"Nikto Finding on Port {port_val}: {desc_val[:75]}"

            reference = f"https://cve.mitre.org/cgi-bin/cvename.cgi?name={cve_val}" if cve_val else "https://cwe.mitre.org"
            if osvdb_val and osvdb_val != "0":
                reference += f" | OSVDB: {osvdb_val}"

            finding = Finding(
                scanner="Nikto",
                severity=severity,
                title=title,
                description=desc_val,
                evidence=evidence,
                recommendation="Review the specific web server configurations, remove sensitive files, apply security patches, or enable missing security headers as described.",
                reference=reference,
                affected_resource=f"{host_val or target}:{port_val}"
            )
            findings.append(finding)

        return findings


def run_scan(target_url: str) -> ScannerResult:
    """
    Executes Nikto using CommandRunner.
    Requires: nikto -h <target> -Format csv -o <csv_file>
    """
    scanner_name = "Nikto"
    if not CommandRunner.binary_exists(NIKTO_PATH):
        logger.warning("Nikto is not installed or not in system PATH.")
        return ScannerResult(
            scanner_name=scanner_name,
            success=False,
            execution_time=0.0,
            error_message="Nikto binary not found. Please install Nikto (e.g. 'apt install nikto')."
        )

    safe_name = clean_filename(target_url)
    output_csv = OUTPUT_DIR / f"nikto_{safe_name}.csv"

    # Define arguments safely
    # Nikto can take a domain, IP or full URL.
    # To prevent prompt hangs, disable interactive mode with -nointeractive
    args = [
        NIKTO_PATH,
        "-h", target_url,
        "-Format", "csv",
        "-o", str(output_csv),
        "-nointeractive"
    ]

    success, output_data, elapsed = CommandRunner.execute(args, timeout=SCAN_TIMEOUTS["nikto"])

    findings = []
    # If the process completed or CSV exists, parse findings
    if output_csv.exists():
        csv_content = output_csv.read_text(encoding="utf-8", errors="ignore")
        if csv_content.strip():
            parser = NiktoParser()
            findings = parser.parse(csv_content, target_url)
            success = True

    return ScannerResult(
        scanner_name=scanner_name,
        success=success,
        execution_time=elapsed,
        output_file=str(output_csv) if output_csv.exists() else None,
        error_message=None if success else f"Scan failed or returned errors:\n{output_data[:200]}",
        findings=findings
    )
