import json
from pathlib import Path
from typing import List, Dict, Any
from core.models import Finding, ScannerResult
from modules.parser import BaseParser
from utils.command_runner import CommandRunner
from utils.logger import logger
from utils.helpers import clean_filename
from config import OUTPUT_DIR, WHATWEB_PATH, SCAN_TIMEOUTS

class WhatWebParser(BaseParser):
    """
    Parses WhatWeb JSON outputs (using --log-json format).
    Extracts CMS, plugins, server headers, frameworks, and programming language.
    """

    def parse(self, file_content: str, target: str) -> List[Finding]:
        findings = []
        if not file_content.strip():
            return findings

        try:
            # WhatWeb JSON log can be a JSON array of scan targets
            data = json.loads(file_content)
        except json.JSONDecodeError as e:
            logger.error(f"Failed to parse WhatWeb JSON output: {e}")
            return findings

        # Ensure we have a list of targets
        if not isinstance(data, list):
            data = [data]

        for target_entry in data:
            plugins = target_entry.get("plugins", {})
            http_status = target_entry.get("http_status", 200)
            
            # Aggregate technologies detected
            technologies = []
            server_header = ""
            powered_by = ""
            cms = ""

            for plugin_name, plugin_data in plugins.items():
                version_info = ""
                # Plugin data can contain string lists or version keys
                if isinstance(plugin_data, dict):
                    version_list = plugin_data.get("version", [])
                    if version_list:
                        if isinstance(version_list, list):
                            version_info = f" ({', '.join(map(str, version_list))})"
                        else:
                            version_info = f" ({version_list})"
                
                tech_entry = f"{plugin_name}{version_info}"
                technologies.append(tech_entry)

                # Track specific key items
                lower_plugin = plugin_name.lower()
                if lower_plugin == "httpserver":
                    server_header = ", ".join(plugin_data.get("string", [])) if "string" in plugin_data else ""
                elif lower_plugin == "x-powered-by":
                    powered_by = ", ".join(plugin_data.get("string", [])) if "string" in plugin_data else ""
                elif lower_plugin in ["wordpress", "drupal", "joomla", "shopify", "magento"]:
                    cms = plugin_name

            if technologies:
                evidence = (
                    f"Target URL: {target}\n"
                    f"HTTP Status: {http_status}\n"
                    f"Server Header: {server_header or 'Not Detected'}\n"
                    f"X-Powered-By: {powered_by or 'Not Detected'}\n"
                    f"Detected Components:\n" + "\n".join([f"- {t}" for t in technologies])
                )
                
                title = "Web Technology Fingerprint Detected"
                description = f"Fingerprinting detected the following technologies running on the target application: {', '.join(technologies)}."
                if cms:
                    description += f" Active Content Management System (CMS): {cms}."
                
                recommendation = (
                    "Ensure all identified technologies, plugins, and platforms are kept up to date. "
                    "Remove unnecessary server response headers (like Server, X-Powered-By) to prevent information disclosure."
                )

                finding = Finding(
                    scanner="WhatWeb",
                    severity="INFO",
                    title=title,
                    description=description,
                    evidence=evidence,
                    recommendation=recommendation,
                    reference="https://github.com/urbanadventurer/WhatWeb",
                    affected_resource=target
                )
                findings.append(finding)

        return findings


def run_scan(target_url: str) -> ScannerResult:
    """
    Executes WhatWeb scan using CommandRunner.
    Requires: whatweb --log-json=<json_file> <target>
    """
    scanner_name = "WhatWeb"
    if not CommandRunner.binary_exists(WHATWEB_PATH):
        logger.warning("WhatWeb is not installed or not in system PATH.")
        return ScannerResult(
            scanner_name=scanner_name,
            success=False,
            execution_time=0.0,
            error_message="WhatWeb binary not found. Please install WhatWeb (e.g. 'apt install whatweb')."
        )

    safe_name = clean_filename(target_url)
    output_json = OUTPUT_DIR / f"whatweb_{safe_name}.json"

    # Define arguments safely
    # Note: Using absolute output file paths, and target
    args = [
        WHATWEB_PATH,
        f"--log-json={output_json}",
        target_url
    ]

    success, output_data, elapsed = CommandRunner.execute(args, timeout=SCAN_TIMEOUTS["whatweb"])

    findings = []
    # If file exists, try parsing even if command return code is non-zero (whatweb sometimes returns non-zero code on 4xx/5xx responses)
    if output_json.exists():
        json_content = output_json.read_text(encoding="utf-8", errors="ignore")
        # Ensure we have valid JSON file contents before parsing
        if json_content.strip():
            parser = WhatWebParser()
            findings = parser.parse(json_content, target_url)
            # Override success status to True if we successfully gathered scan findings
            success = True

    return ScannerResult(
        scanner_name=scanner_name,
        success=success,
        execution_time=elapsed,
        output_file=str(output_json) if output_json.exists() else None,
        error_message=None if success else f"Scan failed or returned errors:\n{output_data[:200]}",
        findings=findings
    )
