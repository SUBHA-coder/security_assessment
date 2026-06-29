import sys
import platform
import shutil
from rich.console import Console
from rich.panel import Panel
from rich.text import Text

VERSION = "1.0.0"

def get_system_info() -> str:
    """
    Retrieves system specifications for the report and console banner.
    """
    os_name = platform.system()
    os_release = platform.release()
    python_version = platform.python_version()
    
    # Try parsing /etc/os-release on Linux
    distro = ""
    if os_name == "Linux":
        try:
            with open("/etc/os-release", "r") as f:
                for line in f:
                    if line.startswith("PRETTY_NAME="):
                        distro = line.split("=")[1].strip().replace('"', '')
                        break
        except Exception:
            pass
    if not distro:
        distro = f"{os_name} {os_release}"
        
    return f"OS: {distro} | Python: {python_version} | Platform: {platform.machine()}"

def display_banner(console: Console) -> None:
    """
    Renders the custom ASCII banner and framework metadata to the terminal using Rich.
    """
    banner_text = r"""
    ___         __        ____                      ____
   /   |  __  _/ /_____  / __ \___  _________  ____  / __ \_________
  / /| | / / / / __/ __ \/ /_/ / _ \/ ___/ __ \/ __ \/ /_/ / ___/ __ \
 / ___ |/ /_/ / /_/ /_/ / _, _/  __/ /__/ /_/ / / / / ____/ /  / /_/ /
/_/  |_|\__,_/\__/\____/_/ |_|\___/\___/\____/_/ /_/_/   /_/   \____/
    """
    
    metadata = f"AutoRecon Pro - Automated Security Assessment Framework v{VERSION}\n{get_system_info()}"
    
    combined = Text()
    combined.append(banner_text, style="bold cyan")
    combined.append("\n" + "-" * 75 + "\n", style="dim white")
    combined.append(metadata, style="bold yellow")
    
    panel = Panel(
        combined,
        border_style="blue",
        expand=False,
        title="[bold green]System Initialized[/bold green]",
        subtitle="[bold red]Authorized Testing Only[/bold red]"
    )
    console.print(panel)
