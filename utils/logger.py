import logging
import sys
from pathlib import Path
from logging.handlers import RotatingFileHandler
from config import LOGS_DIR

def setup_logger() -> logging.Logger:
    """
    Sets up the central logger for AutoRecon Pro.
    Logs are written to stdout/stderr and logs/autorecon.log with rotating file handler.
    """
    logger = logging.getLogger("AutoReconPro")
    
    # If logger is already configured, return it
    if logger.handlers:
        return logger
        
    logger.setLevel(logging.DEBUG)

    # Create formatters
    file_formatter = logging.Formatter(
        "[%(asctime)s] [%(levelname)s] [%(filename)s:%(lineno)d] - %(message)s"
    )
    console_formatter = logging.Formatter(
        "[%(asctime)s] [%(levelname)s] - %(message)s",
        datefmt="%H:%M:%S"
    )

    # Console Handler (Only INFO and higher to terminal to keep UI clean, or let rich handle it)
    console_handler = logging.StreamHandler(sys.stdout)
    console_handler.setLevel(logging.INFO)
    console_handler.setFormatter(console_formatter)
    logger.addHandler(console_handler)

    # Rotating File Handler
    log_file_path = LOGS_DIR / "autorecon.log"
    try:
        file_handler = RotatingFileHandler(
            log_file_path,
            maxBytes=10 * 1024 * 1024,  # 10MB
            backupCount=5,
            encoding="utf-8"
        )
        file_handler.setLevel(logging.DEBUG)
        file_handler.setFormatter(file_formatter)
        logger.addHandler(file_handler)
    except Exception as e:
        # Fallback if log directory is unwritable
        print(f"[!] Warning: Could not create log file handler: {e}", file=sys.stderr)

    return logger

# Single instances
logger = setup_logger()
