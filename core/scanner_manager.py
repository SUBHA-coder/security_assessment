import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Dict, List, Callable, Tuple, Any
from rich.console import Console
from rich.live import Live
from rich.table import Table
from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn, TimeElapsedColumn

from core.models import TargetInfo, ScannerResult, Finding
from utils.logger import logger
from utils.helpers import format_time

# Import individual scan engines
import modules.nmap_scan as nmap_scan
import modules.whatweb_scan as whatweb_scan
import modules.sslscan_scan.py as sslscan_scan  # Check import path later
import modules.sslscan_scan as sslscan_scan
import modules.nikto_scan as nikto_scan
import modules.nuclei_scan as nuclei_scan

class ScannerManager:
    """
    Orchestrates the parallel execution of multiple security tools.
    Displays dynamic terminal updates via Rich Live tables.
    """

    def __init__(self, console: Console) -> None:
        self.console = console
        self.scanners: Dict[str, Callable[[str], ScannerResult]] = {
            "Nmap": nmap_scan.run_scan,
            "WhatWeb": whatweb_scan.run_scan,
            "SSLScan": sslscan_scan.run_scan,
            "Nikto": nikto_scan.run_scan,
            "Nuclei": nuclei_scan.run_scan,
        }

    def execute_all(self, target_info: TargetInfo) -> Dict[str, ScannerResult]:
        """
        Executes active scanners concurrently. Updates terminal UI.
        
        Args:
            target_info: Structured details about the target host.
            
        Returns:
            Dictionary of scanner names mapped to execution results.
        """
        results: Dict[str, ScannerResult] = {}
        
        # Target endpoints differ: Nmap/SSLScan prefer Hostname/IP, HTTP tools prefer URL.
        # Determine appropriate target inputs:
        scanner_targets: Dict[str, str] = {
            "Nmap": target_info.ip_address, # Nmap can target IP directly
            "WhatWeb": target_info.preferred_url or target_info.url,
            "SSLScan": target_info.hostname, # SSLScan works best with hostname/domain
            "Nikto": target_info.preferred_url or target_info.url,
            "Nuclei": target_info.preferred_url or target_info.url,
        }

        # Initialize progress table structure
        progress_data: Dict[str, Dict[str, Any]] = {
            name: {"status": "Pending", "time": 0.0, "findings": 0} for name in self.scanners
        }

        def make_table() -> Table:
            table = Table(title="AutoRecon Pro Scanner Activity", border_style="dim")
            table.add_column("Scanner", style="bold cyan")
            table.add_column("Status", style="bold")
            table.add_column("Findings Count", justify="right")
            table.add_column("Duration", justify="right")

            for name, info in progress_data.items():
                status_str = info["status"]
                style = "white"
                if status_str == "Running":
                    style = "yellow blink"
                elif status_str == "Completed":
                    style = "green"
                elif status_str == "Skipped":
                    style = "dim white"
                elif status_str == "Failed":
                    style = "red"
                
                table.add_row(
                    name,
                    f"[{style}]{status_str}[/{style}]",
                    str(info["findings"]),
                    format_time(info["time"]) if info["time"] > 0 else "-"
                )
            return table

        self.console.print("\n[bold green][*] Commencing automated vulnerability scanning...[/bold green]")
        
        # Thread Pool Execution
        with Live(make_table(), console=self.console, refresh_per_second=4) as live:
            with ThreadPoolExecutor(max_workers=len(self.scanners)) as executor:
                # Map futures
                futures = {}
                for name, scan_func in self.scanners.items():
                    target = scanner_targets[name]
                    progress_data[name]["status"] = "Running"
                    live.update(make_table())
                    
                    # Submit task
                    futures[executor.submit(scan_func, target)] = name

                # Process futures as they complete
                for future in as_completed(futures):
                    name = futures[future]
                    try:
                        res: ScannerResult = future.result()
                        results[name] = res
                        
                        if not res.success:
                            if "binary not found" in (res.error_message or "").lower():
                                progress_data[name]["status"] = "Skipped"
                                logger.info(f"Scanner {name} was skipped: {res.error_message}")
                            else:
                                progress_data[name]["status"] = "Failed"
                                logger.error(f"Scanner {name} failed: {res.error_message}")
                        else:
                            progress_data[name]["status"] = "Completed"
                            logger.info(f"Scanner {name} finished successfully in {res.execution_time:.2f}s")
                            
                        progress_data[name]["time"] = res.execution_time
                        progress_data[name]["findings"] = len(res.findings)
                        
                    except Exception as e:
                        logger.error(f"Thread execution error for scanner {name}: {e}")
                        progress_data[name]["status"] = "Failed"
                        results[name] = ScannerResult(
                            scanner_name=name,
                            success=False,
                            execution_time=0.0,
                            error_message=f"Thread crash: {e}"
                        )
                        
                    live.update(make_table())
                    
        return results
