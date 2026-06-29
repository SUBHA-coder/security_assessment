import os
from pathlib import Path

# Base Paths
BASE_DIR = Path(__file__).resolve().parent
OUTPUT_DIR = BASE_DIR / "output"
REPORTS_DIR = BASE_DIR / "reports"
LOGS_DIR = BASE_DIR / "logs"
TEMPLATES_DIR = BASE_DIR / "templates"

# Create directories if they do not exist
for directory in [OUTPUT_DIR, REPORTS_DIR, LOGS_DIR]:
    directory.mkdir(parents=True, exist_ok=True)

# Scanner Configuration
# Binaries are detected dynamically; these are default command names or paths
NMAP_PATH = "nmap"
WHATWEB_PATH = "whatweb"
SSLSCAN_PATH = "sslscan"
NIKTO_PATH = "nikto"
NUCLEI_PATH = "nuclei"

# Default timeouts for scanner subprocess calls (in seconds)
SCAN_TIMEOUTS = {
    "nmap": 600,
    "whatweb": 300,
    "sslscan": 300,
    "nikto": 900,
    "nuclei": 900,
}

# Risk deductions config (100 - deduction)
RISK_DEDUCTIONS = {
    "critical": 25,
    "high": 15,
    "medium": 7,
    "low": 3,
    "info": 1,
}

# Risk Level Classification Rules (min_score, max_score, level_name, level_color)
RISK_LEVELS = [
    (90, 100, "Excellent", "green"),
    (75, 89, "Good", "blue"),
    (50, 74, "Moderate", "yellow"),
    (25, 49, "High Risk", "orange"),
    (0, 24, "Critical Risk", "red"),
]

# Theme & Colors for reports (HTML / Charts)
THEME = {
    "dark_background": "#0f172a",
    "card_background": "rgba(30, 41, 59, 0.7)",
    "text_color": "#f8fafc",
    "accent_color": "#38bdf8",
    "border_color": "rgba(255, 255, 255, 0.1)",
    "severity_colors": {
        "CRITICAL": "#ef4444",
        "HIGH": "#f97316",
        "MEDIUM": "#eab308",
        "LOW": "#3b82f6",
        "INFO": "#64748b",
    }
}
