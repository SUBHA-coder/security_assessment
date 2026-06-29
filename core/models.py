from dataclasses import dataclass, field
from typing import List, Dict, Any, Optional

@dataclass
class Finding:
    """
    Standardized finding format for all vulnerabilities and issues.
    Matches the required schema:
    {
      scanner,
      severity,
      title,
      description,
      evidence,
      recommendation,
      reference,
      affected_resource
    }
    """
    scanner: str
    severity: str  # CRITICAL, HIGH, MEDIUM, LOW, INFO
    title: str
    description: str
    evidence: str
    recommendation: str
    reference: str
    affected_resource: str
    
    def to_dict(self) -> Dict[str, Any]:
        """
        Converts the Finding dataclass into a raw dictionary matching the target schema.
        """
        return {
            "scanner": self.scanner,
            "severity": self.severity.upper(),
            "title": self.title,
            "description": self.description,
            "evidence": self.evidence,
            "recommendation": self.recommendation,
            "reference": self.reference,
            "affected_resource": self.affected_resource
        }

@dataclass
class TargetInfo:
    """
    Dataclass for targeted asset information.
    """
    url: str
    hostname: str
    ip_address: str
    dns_records: Dict[str, Any] = field(default_factory=dict)
    tls_support: bool = False
    preferred_url: str = ""

@dataclass
class ScannerResult:
    """
    Holds the runtime result of an individual scanner.
    """
    scanner_name: str
    success: bool
    execution_time: float
    output_file: Optional[str] = None
    error_message: Optional[str] = None
    findings: List[Finding] = field(default_factory=list)

@dataclass
class AssessmentReport:
    """
    The final aggregated assessment container.
    """
    target_info: TargetInfo
    scan_timestamp: str
    scanners: Dict[str, ScannerResult] = field(default_factory=dict)
    findings: List[Finding] = field(default_factory=list)
    security_score: int = 100
    risk_level: str = "Excellent"
    risk_color: str = "green"
    extra_analysis: Dict[str, Any] = field(default_factory=dict)
