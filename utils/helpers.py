import re
import datetime
from pathlib import Path
from typing import Union
from utils.logger import logger

def format_time(seconds: float) -> str:
    """
    Formats a duration in seconds to a human-readable format.
    """
    if seconds < 60:
        return f"{seconds:.2f}s"
    minutes = int(seconds // 60)
    remaining_secs = seconds % 60
    return f"{minutes}m {remaining_secs:.1f}s"

def clean_filename(target: str) -> str:
    """
    Cleans target hostname or URL to make it safe for file naming.
    """
    # Replace anything that isn't alphanumeric, dot, dash, or underscore
    cleaned = re.sub(r'[^a-zA-Z0-9_\-\.]', '_', target)
    # Remove duplicates of underscores
    cleaned = re.sub(r'_+', '_', cleaned)
    # Strip leading/trailing dots/underscores
    return cleaned.strip('._')

def get_timestamp() -> str:
    """
    Returns standard timestamp for reports and log entries.
    """
    return datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

def get_file_timestamp() -> str:
    """
    Returns a filesystem safe timestamp format.
    """
    return datetime.datetime.now().strftime("%Y%m%d_%H%M%S")

def read_file_safely(file_path: Union[str, Path]) -> str:
    """
    Safely reads file contents and returns them.
    Returns empty string if file does not exist or raises error.
    """
    path = Path(file_path)
    if not path.is_file():
        logger.debug(f"File not found during read: {file_path}")
        return ""
    try:
        return path.read_text(encoding="utf-8", errors="ignore")
    except Exception as e:
        logger.error(f"Error reading file {file_path}: {e}")
        return ""
