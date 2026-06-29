import xml.etree.ElementTree as ET
from pathlib import Path
from typing import List, Tuple
from core.models import Finding, ScannerResult
from modules.parser import BaseParser
from utils.command_runner import CommandRunner
from utils.logger import logger
from utils.helpers import clean_filename
from config import OUTPUT_DIR, NMAP_PATH, SCAN_TIMEOUTS

class NmapParser(BaseParser):
    """
    Parses Nmap XML files. Extracts host details, open ports, service versions,
    and OS detection findings.
    """
    
    def parse(self, file_content: str, target: str) -> List[Finding]:
        findings = []
        if not file_content:
            return findings
            
        try:
            root = ET.fromstring(file_content)
        except ET.ParseError as e:
            logger.error(f"Failed to parse Nmap XML content: {e}")
            return findings

        # Loop through all hosts in the scan
        for host in root.findall("host"):
            # Check host status (up/down)
            status = host.find("status")
            if status is not None and status.get("state") != "up":
                continue

            # Extract Hostnames
            hostnames = []
            hostnames_elem = host.find("hostnames")
            if hostnames_elem is not None:
                for hn in hostnames_elem.findall("hostname"):
                    name = hn.get("name")
                    if name:
                        hostnames.append(name)
            hostnames_str = ", ".join(hostnames) if hostnames else "Unknown"

            # Extract OS Info
            os_match = "Unknown OS"
            os_elem = host.find("os")
            if os_elem is not None:
                osmatch_list = os_elem.findall("osmatch")
                if osmatch_list:
                    # Choose highest accuracy match
                    best_match = max(osmatch_list, key=lambda x: int(x.get("accuracy", 0)))
                    os_match = best_match.get("name", "Unknown OS")

            # Extract Port / Service details
            ports_elem = host.find("ports")
            if ports_elem is not None:
                for port in ports_elem.findall("port"):
                    portid = port.get("portid")
                    protocol = port.get("protocol", "tcp")
                    
                    state_elem = port.find("state")
                    if state_elem is None or state_elem.get("state") != "open":
                        continue
                        
                    service_elem = port.find("service")
                    service_name = "unknown"
                    product = ""
                    version = ""
                    extrainfo = ""
                    
                    if service_elem is not None:
                        service_name = service_elem.get("name", "unknown")
                        product = service_elem.get("product", "")
                        version = service_elem.get("version", "")
                        extrainfo = service_elem.get("extrainfo", "")

                    service_detail = f"{product} {version} {extrainfo}".strip()
                    evidence = f"Port: {portid}/{protocol}\nService: {service_name}\nProduct Info: {service_detail}"
                    
                    title = f"Open Port Detected: {portid}/{protocol} ({service_name})"
                    description = (
                        f"The port {portid}/{protocol} is open and running service '{service_name}'. "
                        f"Hostnames: {hostnames_str}. OS Detected: {os_match}."
                    )
                    recommendation = (
                        "Verify whether this service is authorized and required to be exposed. "
                        "Keep the service software updated and implement host-based firewalls to restrict access if necessary."
                    )
                    
                    # Create normalized finding
                    finding = Finding(
                        scanner="Nmap",
                        severity="INFO",  # Ports are structural info unless running vuln scan, but we document them as INFO
                        title=title,
                        description=description,
                        evidence=evidence,
                        recommendation=recommendation,
                        reference="https://nmap.org",
                        affected_resource=f"{target}:{portid}"
                    )
                    findings.append(finding)
                    
        return findings


def run_scan(target_host: str) -> ScannerResult:
    """
    Executes Nmap scan using CommandRunner.
    Requires: nmap -Pn -sV -sC -O -T4 -oX <xml_file> <target>
    """
    scanner_name = "Nmap"
    if not CommandRunner.binary_exists(NMAP_PATH):
        logger.warning("Nmap is not installed or not in system PATH.")
        return ScannerResult(
            scanner_name=scanner_name,
            success=False,
            execution_time=0.0,
            error_message="Nmap binary not found. Please install Nmap (e.g. 'apt install nmap')."
        )
        
    safe_name = clean_filename(target_host)
    output_xml = OUTPUT_DIR / f"nmap_{safe_name}.xml"
    
    # Define command arguments
    # Note: -O requires root privileges. If not root, Nmap will fail.
    # We will log a fallback warning or try to run without -O if it fails, or explicitly check.
    # To maximize reliability, if running as non-root we will check, but standard is root on Kali.
    args = [
        NMAP_PATH,
        "-Pn",
        "-sV",
        "-sC",
        "-O",
        "-T4",
        "-oX", str(output_xml),
        target_host
    ]
    
    success, output_data, elapsed = CommandRunner.execute(args, timeout=SCAN_TIMEOUTS["nmap"])
    
    if not success and "requires root privileges" in output_data.lower():
        # Fallback without -O if permission denied
        logger.warning("Nmap OS detection (-O) requires root. Re-running Nmap without OS detection.")
        args = [
            NMAP_PATH,
            "-Pn",
            "-sV",
            "-sC",
            "-T4",
            "-oX", str(output_xml),
            target_host
        ]
        success, output_data, elapsed = CommandRunner.execute(args, timeout=SCAN_TIMEOUTS["nmap"])

    findings = []
    if success and output_xml.exists():
        xml_content = output_xml.read_text(encoding="utf-8", errors="ignore")
        parser = NmapParser()
        findings = parser.parse(xml_content, target_host)
        
    return ScannerResult(
        scanner_name=scanner_name,
        success=success,
        execution_time=elapsed,
        output_file=str(output_xml) if output_xml.exists() else None,
        error_message=None if success else f"Scan failed or returned errors:\n{output_data[:200]}",
        findings=findings
    )
