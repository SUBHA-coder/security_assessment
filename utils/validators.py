import re
import socket
import urllib.parse
from typing import Tuple, Optional
import requests
from utils.logger import logger

class TargetValidator:
    """
    Validates target URLs, resolves domains, performs DNS queries, and detects HTTPS availability.
    """

    @staticmethod
    def validate_and_parse(target: str) -> Tuple[bool, Optional[str], Optional[str], Optional[str]]:
        """
        Validates target structure. Supports domains, IPs, and full URLs.
        
        Returns:
            Tuple of (is_valid, sanitized_url, hostname, ip_address)
        """
        target = target.strip()
        if not target:
            return False, None, None, None
            
        # Ensure scheme is present for parsing, fallback to http:// if not
        parsed_url = urllib.parse.urlparse(target)
        if not parsed_url.scheme:
            target_with_scheme = f"http://{target}"
            parsed_url = urllib.parse.urlparse(target_with_scheme)
        else:
            target_with_scheme = target

        hostname = parsed_url.hostname
        if not hostname:
            # Check if target is just a domain or IP without paths
            hostname = parsed_url.path.split('/')[0]
            # Recheck URL parsing with schema
            target_with_scheme = f"http://{hostname}"
            parsed_url = urllib.parse.urlparse(target_with_scheme)
            hostname = parsed_url.hostname

        if not hostname:
            return False, None, None, None

        # Validate hostname format (RFC 1123 / IP Check)
        hostname_regex = re.compile(
            r'^(([a-zA-Z0-9]|[a-zA-Z0-9][a-zA-Z0-9\-]*[a-zA-Z0-9])\.)*([A-Za-z0-9]|[A-Za-z0-9][A-Za-z0-9\-]*[A-Za-z0-9])$'
        )
        is_ip = TargetValidator.is_valid_ip(hostname)
        is_domain = bool(hostname_regex.match(hostname))

        if not (is_ip or is_domain):
            logger.warning(f"Invalid target hostname format: {hostname}")
            return False, None, None, None

        # Resolve IP Address
        ip_address = TargetValidator.resolve_dns(hostname)
        if not ip_address:
            logger.warning(f"DNS Resolution failed for hostname: {hostname}")
            return False, None, hostname, None

        # Normalize URL
        # If the user did not supply a scheme, we default to whatever protocol was parsed
        # or we verify HTTPS below.
        return True, target_with_scheme, hostname, ip_address

    @staticmethod
    def is_valid_ip(ip_str: str) -> bool:
        """
        Verifies if the string is a valid IPv4 or IPv6 address.
        """
        try:
            socket.inet_aton(ip_str)
            return True
        except socket.error:
            pass
            
        try:
            socket.inet_pton(socket.AF_INET6, ip_str)
            return True
        except socket.error:
            pass
            
        return False

    @staticmethod
    def resolve_dns(hostname: str) -> Optional[str]:
        """
        Resolves domain hostnames to IP addresses.
        """
        try:
            return socket.gethostbyname(hostname)
        except socket.gaierror as e:
            logger.error(f"DNS resolution failure for host {hostname}: {e}")
            return None

    @staticmethod
    def detect_https(url: str, timeout: int = 5) -> Tuple[bool, str]:
        """
        Verifies if HTTPS is active on the target endpoint.
        Returns a tuple of (supports_https, preferred_url).
        """
        parsed = urllib.parse.urlparse(url)
        hostname = parsed.hostname or parsed.path.split('/')[0]
        
        # Test HTTPS connection
        https_url = f"https://{hostname}"
        try:
            # We ignore certificate warnings for scanning purposes, but attempt the handshake
            response = requests.get(
                https_url,
                timeout=timeout,
                allow_redirects=True,
                headers={"User-Agent": "AutoReconPro/1.0.0"},
                verify=False
            )
            # If we connected successfully, target supports HTTPS
            logger.info(f"Target supports HTTPS: {https_url} (HTTP {response.status_code})")
            return True, https_url
        except requests.exceptions.RequestException as e:
            logger.info(f"HTTPS connection failed for {https_url}: {e}. Falling back to HTTP.")
            return False, f"http://{hostname}"
