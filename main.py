import sys
import argparse
from pathlib import Path
from rich.console import Console
from rich.prompt import Prompt
from rich.table import Table

# Configurations & Models
import config
from core.models import TargetInfo, AssessmentReport
from core.scanner_manager import ScannerManager
from core.risk_engine import RiskEngine
from core.analyzer import PassiveAnalyzer
from core.exporter import Exporter
from core.report_engine import ReportEngine

# Utilities
from utils.banner import display_banner
from utils.logger import logger
from utils.validators import TargetValidator
from utils.helpers import get_timestamp, get_file_timestamp, clean_filename, format_time

def main() -> None:
    """
    Main application orchestrator. Prompts targets, validates domains/IPs,
    triggers parallel scanners, processes risk score deductions, running
    passive checks, and writing report engines.
    """
    console = Console()
    
    # Display framework branding
    display_banner(console)

    # Prompt user for scan target
    target_input = Prompt.ask(
        "\nEnter Target URL, Domain or IP (e.g. example.com or 192.168.1.1)",
        default="example.com"
    ).strip()

    # Step 1-4: Target validation, DNS resolution, IP resolution, HTTPS detection
    console.print("\n[bold green][*] Conducting pre-scan target verification...[/bold green]")
    is_valid, sanitized_url, hostname, ip_address = TargetValidator.validate_and_parse(target_input)

    if not is_valid or not hostname or not ip_address:
        console.print(f"[bold red][!] Error: Target validation failed for: {target_input}. Check DNS connectivity.[/bold red]")
        sys.exit(1)

    logger.info(f"Target validated. URL: {sanitized_url} | Hostname: {hostname} | IP: {ip_address}")

    # Perform HTTPS detection
    supports_https, preferred_url = TargetValidator.detect_https(sanitized_url)

    target_info = TargetInfo(
        url=sanitized_url,
        hostname=hostname,
        ip_address=ip_address,
        tls_support=supports_https,
        preferred_url=preferred_url
    )

    # Output target stats table to console
    target_table = Table(title="Validated Target Profile", border_style="cyan")
    target_table.add_column("Property", style="bold yellow")
    target_table.add_column("Value", style="white")
    target_table.add_row("Hostname / Domain", hostname)
    target_table.add_row("Resolved IP Address", ip_address)
    target_table.add_row("Base URL Tested", sanitized_url)
    target_table.add_row("Preferred URL Protocol", preferred_url)
    target_table.add_row("HTTPS Encryption Supported", "Yes" if supports_https else "No")
    console.print(target_table)

    # Step 5-9: Parallel Security Scanners Execution (Nmap, WhatWeb, SSLScan, Nikto, Nuclei)
    manager = ScannerManager(console)
    scan_results = manager.execute_all(target_info)

    # Step 10: Parse and aggregate findings from all tools
    all_findings = []
    for name, res in scan_results.items():
        if res.success and res.findings:
            all_findings.extend(res.findings)

    # Step 10+: Run passive and structural checks
    console.print("\n[bold green][*] Initiating passive analysis & HSTS checks...[/bold green]")
    passive_findings = PassiveAnalyzer.run_passive_checks(target_info)
    all_findings.extend(passive_findings)

    # Step 11: Deduplicate and consolidate findings
    consolidated_findings = PassiveAnalyzer.deduplicate_findings(all_findings)

    # Step 12: Calculate overall risk rating score
    score, risk_level, risk_color = RiskEngine.calculate_score(consolidated_findings)

    # Compile the final report container
    assessment_report = AssessmentReport(
        target_info=target_info,
        scan_timestamp=get_timestamp(),
        scanners=scan_results,
        findings=consolidated_findings,
        security_score=score,
        risk_level=risk_level,
        risk_color=risk_color
    )

    # Step 13-15: Export Reports (HTML, CSV, JSON)
    safe_target = clean_filename(hostname)
    file_ts = get_file_timestamp()
    
    html_report_path = config.REPORTS_DIR / f"report_{safe_target}_{file_ts}.html"
    csv_report_path = config.REPORTS_DIR / f"report_{safe_target}_{file_ts}.csv"
    json_report_path = config.REPORTS_DIR / f"report_{safe_target}_{file_ts}.json"

    console.print("\n[bold green][*] Generating assessment report exports...[/bold green]")
    
    # Render Plotly & HTML
    reporter = ReportEngine()
    html_ok = reporter.generate_html_report(assessment_report, html_report_path)
    
    # Export flat CSV
    csv_ok = Exporter.export_to_csv(consolidated_findings, csv_report_path)
    
    # Export full JSON
    json_ok = Exporter.export_to_json(assessment_report, json_report_path)

    # Step 16: Display professional terminal summary
    console.print("\n[bold cyan]" + "="*75 + "[/bold cyan]")
    console.print("                     [bold white]ASSESSMENT EXECUTION SUMMARY[/bold white]")
    console.print("[bold cyan]" + "="*75 + "[/bold cyan]")
    
    # Summary of findings by severity
    critical_count = sum(1 for f in consolidated_findings if f.severity.upper() == "CRITICAL")
    high_count = sum(1 for f in consolidated_findings if f.severity.upper() == "HIGH")
    medium_count = sum(1 for f in consolidated_findings if f.severity.upper() == "MEDIUM")
    low_count = sum(1 for f in consolidated_findings if f.severity.upper() == "LOW")
    info_count = sum(1 for f in consolidated_findings if f.severity.upper() == "INFO")

    console.print(f"Target Host:       [bold yellow]{hostname}[/bold yellow] ({ip_address})")
    console.print(f"Risk Evaluation:   [bold {risk_color}]{risk_level} (Security Score: {score}/100)[/bold {risk_color}]")
    console.print(f"Total Findings:    [bold white]{len(consolidated_findings)}[/bold white]")
    
    severity_breakdown = (
        f"[bold red]CRITICAL: {critical_count}[/bold red] | "
        f"[bold orange3]HIGH: {high_count}[/bold orange3] | "
        f"[bold yellow]MEDIUM: {medium_count}[/bold yellow] | "
        f"[bold blue]LOW: {low_count}[/bold blue] | "
        f"[bold dim white]INFO: {info_count}[/bold dim white]"
    )
    console.print(f"Severity Profile:  {severity_breakdown}")
    console.print(f"Scan Duration:     {format_time(sum(r.execution_time for r in scan_results.values()))}")
    
    console.print("\n[bold green][+] Exported Reports:[/bold green]")
    if html_ok:
        console.print(f"    - HTML Report:  [bold white]{html_report_path}[/bold white]")
    if csv_ok:
        console.print(f"    - CSV Export:   [bold white]{csv_report_path}[/bold white]")
    if json_ok:
        console.print(f"    - JSON Dump:    [bold white]{json_report_path}[/bold white]")
        
    console.print("\n[bold green][*] Assessment scan successfully completed.[/bold green]")

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n[!] User aborted execution. Terminating scan engine gracefully...")
        sys.exit(0)
