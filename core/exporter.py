import csv
import json
from pathlib import Path
from typing import List, Dict, Any
from core.models import Finding, AssessmentReport
from utils.logger import logger

class Exporter:
    """
    Handles report exports to JSON and CSV formats according to standard structures.
    """

    @staticmethod
    def export_to_json(report: AssessmentReport, output_path: Path) -> bool:
        """
        Saves full normalized assessment report object into JSON format.
        """
        logger.info(f"Exporting assessment report to JSON: {output_path}")
        
        try:
            # Construct JSON serializable dictionary representation
            data: Dict[str, Any] = {
                "target_info": {
                    "url": report.target_info.url,
                    "hostname": report.target_info.hostname,
                    "ip_address": report.target_info.ip_address,
                    "dns_records": report.target_info.dns_records,
                    "tls_support": report.target_info.tls_support,
                    "preferred_url": report.target_info.preferred_url
                },
                "scan_timestamp": report.scan_timestamp,
                "security_score": report.security_score,
                "risk_level": report.risk_level,
                "risk_color": report.risk_color,
                "findings": [f.to_dict() for f in report.findings],
                "scanners_execution": {}
            }

            for name, result in report.scanners.items():
                data["scanners_execution"][name] = {
                    "success": result.success,
                    "execution_time_seconds": result.execution_time,
                    "error_message": result.error_message or "",
                    "findings_count": len(result.findings)
                }

            with open(output_path, "w", encoding="utf-8") as f:
                json.dump(data, f, indent=4)
                
            logger.info("JSON report saved successfully.")
            return True
            
        except Exception as e:
            logger.error(f"Failed to export JSON report: {e}")
            return False

    @staticmethod
    def export_to_csv(findings: List[Finding], output_path: Path) -> bool:
        """
        Exports a flat list of normalized findings to a CSV file.
        Columns match schema requirements:
        Scanner, Severity, Title, Description, Evidence, Recommendation, Reference
        """
        logger.info(f"Exporting findings list to CSV: {output_path}")
        
        headers = [
            "Scanner",
            "Severity",
            "Title",
            "Description",
            "Evidence",
            "Recommendation",
            "Reference"
        ]

        try:
            with open(output_path, "w", encoding="utf-8", newline="") as f:
                writer = csv.writer(f)
                writer.writerow(headers)
                
                for finding in findings:
                    writer.writerow([
                        finding.scanner,
                        finding.severity,
                        finding.title,
                        finding.description,
                        finding.evidence,
                        finding.recommendation,
                        finding.reference
                    ])
                    
            logger.info("CSV report saved successfully.")
            return True
            
        except Exception as e:
            logger.error(f"Failed to export CSV report: {e}")
            return False
