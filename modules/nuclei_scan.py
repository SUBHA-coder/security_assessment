import json
from pathlib import Path
from typing import List
from core.models import Finding, ScannerResult
from modules.parser import BaseParser
from utils.command_runner import CommandRunner
from utils.logger import logger
from utils.helpers import clean_filename
from config import OUTPUT_DIR, NUCLEI_PATH, SCAN_TIMEOUTS

class NucleiParser(BaseParser):
    """
    Parses Nuclei JSONL (JSON Lines) export outputs.
    Extracts template-id, info (severity, name, description, reference, tags, classification).
    """

    def parse(self, file_content: str, target: str) -> List[Finding]:
        findings = []
        if not file_content.strip():
            return findings

        # Nuclei JSONL format contains one JSON object per line
        for line in file_content.strip().split("\n"):
            if not line.strip():
                continue
            try:
                vuln = json.loads(line)
            except json.JSONDecodeError as e:
                logger.error(f"Failed to parse Nuclei JSONL line: {e}")
                continue

            template_id = vuln.get("template-id", "Unknown")
            info = vuln.get("info", {})
            name = info.get("name", "Unknown Nuclei Vulnerability")
            severity_str = info.get("severity", "info").upper()
            
            # Map standard Nuclei severities to our target format (CRITICAL, HIGH, MEDIUM, LOW, INFO)
            severity = severity_str
            if severity not in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]:
                severity = "INFO"

            description = info.get("description", "No description provided.")
            recommendation = info.get("remediation", "Review and apply vendor security updates or configuration hardening.")
            
            # Extract reference list
            ref_list = info.get("reference")
            reference = ""
            if ref_list:
                if isinstance(ref_list, list):
                    reference = " | ".join(ref_list)
                else:
                    reference = str(ref_list)
            if not reference:
                reference = "https://github.com/projectdiscovery/nuclei"

            matched_url = vuln.get("matched-at", target)
            
            # Extract CVE / CWE metadata if present
            classification = info.get("classification", {})
            cve = classification.get("cve-id", "")
            cwe = classification.get("cwe-id", [])
            
            # Standardize tags
            tags = ", ".join(info.get("tags", [])) if isinstance(info.get("tags"), list) else ""

            evidence = (
                f"Template ID: {template_id}\n"
                f"Matched Endpoint: {matched_url}\n"
                f"Tags: {tags or 'None'}\n"
            )
            if cve:
                evidence += f"CVE: {cve}\n"
            if cwe:
                evidence += f"CWE: {', '.join(cwe) if isinstance(cwe, list) else cwe}\n"

            # Check if there is request / response metadata in the JSON
            request_data = vuln.get("request", "")
            response_data = vuln.get("response", "")
            if request_data:
                # Truncate request/response to keep data manageable
                evidence += f"\n--- REQUEST SENT ---\n{request_data[:300]}\n"
            if response_data:
                evidence += f"\n--- RESPONSE RECEIVED ---\n{response_data[:300]}\n"

            finding = Finding(
                scanner="Nuclei",
                severity=severity,
                title=f"{name} ({template_id})",
                description=description,
                evidence=evidence,
                recommendation=recommendation,
                reference=reference,
                affected_resource=matched_url
            )
            findings.append(finding)

        return findings


def run_scan(target_url: str) -> ScannerResult:
    """
    Executes Nuclei vulnerability scan using CommandRunner.
    Requires: nuclei -u <target> -json-export <jsonl_file>
    """
    scanner_name = "Nuclei"
    if not CommandRunner.binary_exists(NUCLEI_PATH):
        logger.warning("Nuclei is not installed or not in system PATH.")
        return ScannerResult(
            scanner_name=scanner_name,
            success=False,
            execution_time=0.0,
            error_message="Nuclei binary not found. Please install Nuclei (e.g. via 'go install' or projectdiscovery repo)."
        )

    safe_name = clean_filename(target_url)
    output_jsonl = OUTPUT_DIR / f"nuclei_{safe_name}.jsonl"

    # Define arguments safely
    # -je is short for -json-export
    # Running with default templates. Make sure templates are updated beforehand or handle gracefully.
    args = [
        NUCLEI_PATH,
        "-u", target_url,
        "-json-export", str(output_jsonl),
        "-silent" # Keeps console clean
    ]

    success, output_data, elapsed = CommandRunner.execute(args, timeout=SCAN_TIMEOUTS["nuclei"])

    findings = []
    # If file exists, parse findings
    if output_jsonl.exists():
        jsonl_content = output_jsonl.read_text(encoding="utf-8", errors="ignore")
        if jsonl_content.strip():
            parser = NucleiParser()
            findings = parser.parse(jsonl_content, target_url)
            success = True

    return ScannerResult(
        scanner_name=scanner_name,
        success=success,
        execution_time=elapsed,
        output_file=str(output_jsonl) if output_jsonl.exists() else None,
        error_message=None if success else f"Scan failed or returned errors:\n{output_data[:200]}",
        findings=findings
    )
