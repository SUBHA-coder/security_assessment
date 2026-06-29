import urllib.parse
from typing import List, Dict, Any, Tuple
import requests
from bs4 import BeautifulSoup
from core.models import Finding, TargetInfo
from utils.logger import logger

class PassiveAnalyzer:
    """
    Performs passive HTTP and TLS analysis, missing headers checks, finding deduplication,
    and HTTP to HTTPS redirect checks. Does not perform aggressive testing.
    """

    @staticmethod
    def run_passive_checks(target_info: TargetInfo) -> List[Finding]:
        """
        Runs non-intrusive HTTP checks against the target URL.
        """
        findings = []
        url = target_info.preferred_url or target_info.url
        logger.info(f"Running passive HTTP analysis on: {url}")

        try:
            # Check redirect if user passed HTTP but HTTPS is available
            parsed = urllib.parse.urlparse(url)
            if parsed.scheme == "http":
                # Check if it automatically redirects to HTTPS
                r = requests.get(
                    url,
                    timeout=10,
                    headers={"User-Agent": "AutoReconPro/1.0.0"},
                    allow_redirects=False,
                    verify=False
                )
                status = r.status_code
                loc = r.headers.get("Location", "")
                if 300 <= status < 400 and loc.lower().startswith("https"):
                    logger.info(f"Target redirects HTTP to HTTPS automatically (Status {status})")
                else:
                    findings.append(Finding(
                        scanner="PassiveAnalyzer",
                        severity="LOW",
                        title="HTTP to HTTPS Redirect Not Configured",
                        description="The server did not perform an automatic redirect from HTTP to HTTPS when requested.",
                        evidence=f"Status Code: {status}\nRedirect Header: {loc or 'None'}",
                        recommendation="Configure your web server to redirect all HTTP traffic to HTTPS automatically using a 301 Permanent Redirect.",
                        reference="https://cwe.mitre.org/data/definitions/319.html",
                        affected_resource=url
                    ))

            # Fetch headers for common security header analysis
            response = requests.get(
                url,
                timeout=10,
                headers={"User-Agent": "AutoReconPro/1.0.0"},
                verify=False
            )
            headers = response.headers

            # Missing HTTP Security Headers Check
            security_headers = {
                "Strict-Transport-Security": (
                    "HSTS", "MEDIUM", 
                    "HTTP Strict Transport Security (HSTS) header is missing. Without HSTS, attackers can perform SSL stripping attacks.",
                    "Configure the 'Strict-Transport-Security' header with a max-age value (e.g. 'max-age=31536000; includeSubDomains')."
                ),
                "X-Frame-Options": (
                    "Clickjacking", "LOW",
                    "X-Frame-Options header is missing. This allows the page to be framed inside an iframe, making it vulnerable to Clickjacking.",
                    "Configure 'X-Frame-Options' to 'DENY' or 'SAMEORIGIN'."
                ),
                "X-Content-Type-Options": (
                    "MIME Sniffing", "LOW",
                    "X-Content-Type-Options header is missing. Browsers might attempt to sniff MIME types, leading to script execution risks.",
                    "Configure 'X-Content-Type-Options' header set to 'nosniff'."
                ),
                "Content-Security-Policy": (
                    "CSP", "LOW",
                    "Content Security Policy (CSP) header is missing. CSP is crucial to mitigating Cross-Site Scripting (XSS) and data injection.",
                    "Define a robust 'Content-Security-Policy' that restricts script, style, and object loading sources."
                ),
                "Referrer-Policy": (
                    "Referrer Leakage", "INFO",
                    "Referrer-Policy header is missing. Secure referrers should be enforced to prevent leaking sensitive query variables.",
                    "Configure 'Referrer-Policy' to 'strict-origin-when-cross-origin' or 'no-referrer'."
                )
            }

            for header_name, (vuln_type, severity, desc, rec) in security_headers.items():
                if header_name not in headers:
                    findings.append(Finding(
                        scanner="PassiveAnalyzer",
                        severity=severity,
                        title=f"Missing Security Header: {header_name}",
                        description=desc,
                        evidence=f"Target Headers:\n" + "\n".join([f"{k}: {v}" for k, v in headers.items()]),
                        recommendation=rec,
                        reference=f"https://owasp.org/www-project-secure-headers/",
                        affected_resource=url
                    ))

        except requests.exceptions.RequestException as e:
            logger.error(f"Passive HTTP analysis connection failed: {e}")
            
        return findings

    @staticmethod
    def deduplicate_findings(findings: List[Finding]) -> List[Finding]:
        """
        Deduplicates scan findings to ensure reports do not contain redunant items.
        Groups by: title, severity, and affected_resource.
        """
        seen: Dict[Tuple[str, str, str], Finding] = {}
        logger.info(f"Deduplicating findings. Initial count: {len(findings)}")

        for finding in findings:
            # Normalize strings for matching keys
            key = (
                finding.title.strip().lower(),
                finding.severity.strip().upper(),
                finding.affected_resource.strip().lower()
            )
            
            if key not in seen:
                seen[key] = finding
            else:
                # Merge evidence or keep the one with longer/more detailed content
                existing = seen[key]
                if len(finding.evidence) > len(existing.evidence):
                    # Retain the one with more verbose output
                    seen[key] = finding
                logger.debug(f"Duplicate finding filtered: '{finding.title}' on '{finding.affected_resource}'")

        deduped = list(seen.values())
        logger.info(f"Deduplicated finished. Final consolidated count: {len(deduped)}")
        return deduped
