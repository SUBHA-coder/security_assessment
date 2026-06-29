import xml.etree.ElementTree as ET
from pathlib import Path
from typing import List
from core.models import Finding, ScannerResult
from modules.parser import BaseParser
from utils.command_runner import CommandRunner
from utils.logger import logger
from utils.helpers import clean_filename
from config import OUTPUT_DIR, SSLSCAN_PATH, SCAN_TIMEOUTS

class SSLScanParser(BaseParser):
    """
    Parses SSLScan XML output files. Extracts:
    - Supported protocols (including SSLv2, SSLv3, TLS 1.0, 1.1 which are weak)
    - Supported ciphers (weak / strong)
    - Certificate details (expiry, self-signed, weak signature algorithms)
    """

    def parse(self, file_content: str, target: str) -> List[Finding]:
        findings = []
        if not file_content:
            return findings

        try:
            root = ET.fromstring(file_content)
        except ET.ParseError as e:
            logger.error(f"Failed to parse SSLScan XML output: {e}")
            return findings

        ssl_test_elem = root.find("ssltest")
        if ssl_test_elem is None:
            # Try to match root if root is ssltest itself
            if root.tag == "ssltest":
                ssl_test_elem = root
            else:
                return findings

        # Check for certificate configuration issues
        certificate = ssl_test_elem.find("certificate")
        if certificate is not None:
            self_signed = certificate.find("self-signed")
            expired = certificate.find("expired")
            signature_algorithm = certificate.find("signature-algorithm")
            valid_to = certificate.find("valid-to")
            issuer = certificate.find("issuer")

            evidence = (
                f"Issuer: {issuer.text if issuer is not None else 'Unknown'}\n"
                f"Valid To: {valid_to.text if valid_to is not None else 'Unknown'}\n"
                f"Signature Algorithm: {signature_algorithm.text if signature_algorithm is not None else 'Unknown'}\n"
            )

            # 1. Self-Signed Certificate Check
            if self_signed is not None and self_signed.text == "true":
                findings.append(Finding(
                    scanner="SSLScan",
                    severity="HIGH",
                    title="Self-Signed SSL/TLS Certificate Detected",
                    description="The server uses a self-signed SSL/TLS certificate. Clients cannot verify the identity of the host, making it vulnerable to MITM attacks.",
                    evidence=evidence + "Self-Signed: True",
                    recommendation="Install a trusted certificate signed by a valid public Certificate Authority (CA).",
                    reference="https://cwe.mitre.org/data/definitions/295.html",
                    affected_resource=target
                ))

            # 2. Expired Certificate Check
            if expired is not None and expired.text == "true":
                findings.append(Finding(
                    scanner="SSLScan",
                    severity="HIGH",
                    title="Expired SSL/TLS Certificate",
                    description="The server SSL/TLS certificate has expired, causing validation errors in user browsers and security clients.",
                    evidence=evidence + "Expired: True",
                    recommendation="Renew the certificate and install the active valid replacement.",
                    reference="https://cwe.mitre.org/data/definitions/298.html",
                    affected_resource=target
                ))

            # 3. Weak Signature Algorithm Check (e.g. MD5, SHA1)
            if signature_algorithm is not None and signature_algorithm.text:
                sig_algo = signature_algorithm.text.lower()
                if "sha1" in sig_algo or "md5" in sig_algo:
                    findings.append(Finding(
                        scanner="SSLScan",
                        severity="MEDIUM",
                        title=f"Weak Certificate Signature Algorithm ({signature_algorithm.text})",
                        description=f"The certificate is signed using a weak algorithm ({signature_algorithm.text}). Collision attacks are mathematically viable.",
                        evidence=evidence,
                        recommendation="Reissue the certificate using a modern, secure signature algorithm such as SHA-256.",
                        reference="https://cwe.mitre.org/data/definitions/327.html",
                        affected_resource=target
                    ))

        # Check for Weak TLS/SSL Protocols enabled
        weak_protocols = []
        enabled_protocols = []
        for protocol in ssl_test_elem.findall("protocol"):
            status = protocol.get("status")
            name = protocol.get("type")
            version = protocol.get("version")
            
            if status == "enabled":
                full_name = f"{name} {version}".strip()
                enabled_protocols.append(full_name)
                # Check for SSLv2, SSLv3, TLSv1.0, TLSv1.1
                if name.lower() in ["ssl", "sslv2", "sslv3"] or (name.lower() == "tls" and version in ["1.0", "1.1"]):
                    weak_protocols.append(full_name)

        if weak_protocols:
            evidence_protocols = "Enabled Weak Protocols:\n" + "\n".join([f"- {p}" for p in weak_protocols])
            findings.append(Finding(
                scanner="SSLScan",
                severity="MEDIUM",
                title="Deprecated SSL/TLS Protocols Enabled",
                description=f"The target host supports one or more deprecated or cryptographically weak protocols: {', '.join(weak_protocols)}.",
                evidence=evidence_protocols,
                recommendation="Disable SSLv2, SSLv3, TLS 1.0, and TLS 1.1 in the server's SSL/TLS configuration. Support only TLS 1.2 and TLS 1.3.",
                reference="https://datatracker.ietf.org/doc/html/rfc8996",
                affected_resource=target
            ))

        # Check for Weak Ciphers (Null Ciphers, Anonymous, or Export ciphers, or RC4, 3DES, Sweet32)
        weak_ciphers = []
        for cipher in ssl_test_elem.findall("cipher"):
            status = cipher.get("status")
            if status != "accepted":
                continue
            
            cipher_name = cipher.get("cipher") or ""
            strength = cipher.get("strength") or ""
            bits = int(cipher.get("bits") or 0)
            proto_name = cipher.get("protocol") or ""
            
            # Identify weak cipher suites
            is_weak = False
            reason = ""
            
            cipher_name_lower = cipher_name.lower()
            if "null" in cipher_name_lower:
                is_weak = True
                reason = "Null encryption (does not encrypt)"
            elif "anon" in cipher_name_lower:
                is_weak = True
                reason = "Anonymous connection (no authentication)"
            elif "export" in cipher_name_lower:
                is_weak = True
                reason = "Export grade restriction (weak bit-length)"
            elif "rc4" in cipher_name_lower:
                is_weak = True
                reason = "RC4 cipher suite has known vulnerabilities (RC4 biases)"
            elif "3des" in cipher_name_lower or "des" in cipher_name_lower:
                is_weak = True
                reason = "DES/3DES suites are vulnerable to SWEET32 collisions"
            elif bits < 128:
                is_weak = True
                reason = f"Weak encryption strength ({bits} bits)"

            if is_weak:
                weak_ciphers.append(f"{proto_name} - {cipher_name} ({bits} bits) - Reason: {reason}")

        if weak_ciphers:
            findings.append(Finding(
                scanner="SSLScan",
                severity="MEDIUM",
                title="Weak SSL/TLS Cipher Suites Enabled",
                description="The server accepts weak cryptographic cipher suites, leaving connections vulnerable to decryption or MITM attacks.",
                evidence="Enabled Weak Cipher Suites:\n" + "\n".join(weak_ciphers),
                recommendation="Disable export, null, anonymous, RC4, and 3DES/DES ciphers. Reconfigure the server to prioritize secure ciphers like AES-GCM or CHACHA20-POLY1305.",
                reference="https://cwe.mitre.org/data/definitions/327.html",
                affected_resource=target
            ))

        return findings


def run_scan(target_host: str) -> ScannerResult:
    """
    Executes SSLScan using CommandRunner.
    Requires: sslscan --xml=<xml_file> <target>
    """
    scanner_name = "SSLScan"
    if not CommandRunner.binary_exists(SSLSCAN_PATH):
        logger.warning("SSLScan is not installed or not in system PATH.")
        return ScannerResult(
            scanner_name=scanner_name,
            success=False,
            execution_time=0.0,
            error_message="SSLScan binary not found. Please install SSLScan (e.g. 'apt install sslscan')."
        )

    safe_name = clean_filename(target_host)
    output_xml = OUTPUT_DIR / f"sslscan_{safe_name}.xml"

    # Define arguments safely
    args = [
        SSLSCAN_PATH,
        f"--xml={output_xml}",
        target_host
    ]

    success, output_data, elapsed = CommandRunner.execute(args, timeout=SCAN_TIMEOUTS["sslscan"])

    findings = []
    # If the process succeeded or output XML exists, parse findings
    if output_xml.exists():
        xml_content = output_xml.read_text(encoding="utf-8", errors="ignore")
        if xml_content.strip():
            parser = SSLScanParser()
            findings = parser.parse(xml_content, target_host)
            # If findings parsed, count run as success
            success = True

    return ScannerResult(
        scanner_name=scanner_name,
        success=success,
        execution_time=elapsed,
        output_file=str(output_xml) if output_xml.exists() else None,
        error_message=None if success else f"Scan failed or returned errors:\n{output_data[:200]}",
        findings=findings
    )
