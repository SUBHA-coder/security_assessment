from typing import List, Tuple
from core.models import Finding
from config import RISK_DEDUCTIONS, RISK_LEVELS
from utils.logger import logger

class RiskEngine:
    """
    Computes numerical risk score from a set of finding objects.
    
    Overall score formula:
    Security Score = 100 - SUM(deductions)
    Values are capped between 0 and 100.
    
    Deduction Weights:
    Critical: 25
    High: 15
    Medium: 7
    Low: 3
    Info: 1
    """

    @staticmethod
    def calculate_score(findings: List[Finding]) -> Tuple[int, str, str]:
        """
        Calculates score and maps to a risk level classification.
        
        Args:
            findings: List of normalized Finding dataclass objects.
            
        Returns:
            Tuple: (score, risk_level, risk_color)
        """
        deductions = 0
        logger.info(f"Computing risk score for {len(findings)} findings.")

        for finding in findings:
            severity = finding.severity.lower()
            weight = RISK_DEDUCTIONS.get(severity, 0)
            deductions += weight
            logger.debug(f"Finding: '{finding.title}' | Severity: {finding.severity} | Deduction: {weight}")

        score = 100 - deductions
        if score < 0:
            score = 0
            
        # Map score to level
        risk_level = "Critical Risk"
        risk_color = "red"
        
        for min_val, max_val, name, color in RISK_LEVELS:
            if min_val <= score <= max_val:
                risk_level = name
                risk_color = color
                break
                
        logger.info(f"Risk Score calculation completed: {score}/100 ({risk_level})")
        return score, risk_level, risk_color
