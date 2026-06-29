import os
import sys
import subprocess
import time
import shutil
from typing import List, Tuple, Optional
from utils.logger import logger

class CommandRunner:
    """
    Safely executes CLI tools using subprocess without shell=True to prevent injection vulnerabilities.
    Handles timeouts, checks for binary existence, and captures output logs.
    """

    @classmethod
    def _get_env(cls) -> dict:
        """
        Returns an environment copy with common search paths appended to PATH.
        """
        env = os.environ.copy()
        path_val = env.get("PATH", "")
        common_paths = [
            "/usr/local/bin",
            "/opt/homebrew/bin",
            "/opt/homebrew/sbin",
            "/usr/bin",
            "/bin",
            "/usr/sbin",
            "/sbin",
            os.path.expanduser("~/go/bin")
        ]
        additional_paths = [p for p in common_paths if os.path.exists(p)]
        if additional_paths:
            if path_val:
                env["PATH"] = ":".join(additional_paths) + ":" + path_val
            else:
                env["PATH"] = ":".join(additional_paths)
        return env

    @staticmethod
    def execute(args: List[str], timeout: int = 600) -> Tuple[bool, str, float]:
        """
        Executes a process and returns the status, output, and execution time.
        
        Args:
            args: A list of command arguments (e.g. ['nmap', '-Pn', '127.0.0.1'])
            timeout: Maximum execution time in seconds.
            
        Returns:
            A tuple of (success_status, output_string, execution_time_in_seconds).
        """
        start_time = time.time()
        cmd_str = " ".join(args)
        logger.info(f"Running command: {cmd_str}")

        try:
            # shell=False is used explicitly to prevent command injection
            result = subprocess.run(
                args,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=timeout,
                shell=False,
                env=CommandRunner._get_env()
            )
            
            execution_time = time.time() - start_time
            
            if result.returncode == 0:
                logger.info(f"Command completed successfully: {cmd_str} in {execution_time:.2f}s")
                combined_output = result.stdout + (result.stderr if result.stderr else "")
                return True, combined_output, execution_time
            else:
                logger.warning(
                    f"Command returned non-zero code {result.returncode} for: {cmd_str}. "
                    f"Error: {result.stderr}"
                )
                combined_output = result.stdout + (result.stderr if result.stderr else "")
                return False, combined_output, execution_time

        except subprocess.TimeoutExpired as e:
            execution_time = time.time() - start_time
            logger.error(f"Command timed out after {timeout} seconds: {cmd_str}")
            # Try to recover stdout/stderr from timeout exception if possible
            partial_stdout = e.stdout.decode('utf-8', errors='ignore') if isinstance(e.stdout, bytes) else (e.stdout or "")
            partial_stderr = e.stderr.decode('utf-8', errors='ignore') if isinstance(e.stderr, bytes) else (e.stderr or "")
            return False, f"Error: Command Timed Out\n{partial_stdout}\n{partial_stderr}", execution_time
            
        except FileNotFoundError:
            execution_time = time.time() - start_time
            err_msg = f"Binary not found or missing from path: {args[0]}"
            logger.error(err_msg)
            return False, err_msg, execution_time
            
        except Exception as e:
            execution_time = time.time() - start_time
            err_msg = f"Unexpected error executing command {args[0]}: {e}"
            logger.error(err_msg)
            return False, err_msg, execution_time
            
    @staticmethod
    def binary_exists(binary_name: str) -> bool:
        """
        Checks if a given binary is executable and exists on the target host's PATH.
        """
        env_path = CommandRunner._get_env().get("PATH", "")
        # shutil.which checks if command is in environment's PATH
        exists = sys.platform != "win32" and (shutil.which(binary_name, path=env_path) is not None)
        # For simplicity and cross-platform checks:
        if not exists:
            exists = shutil.which(binary_name, path=env_path) is not None
        return bool(exists)
