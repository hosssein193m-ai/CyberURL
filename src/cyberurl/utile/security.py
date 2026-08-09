"""Security-related functions."""

import ssl
import socket
from typing import Dict, Any, List
from urllib.parse import urlparse
from ..URL import URL
from ..Security import URLScanner
from .core import get, head
import requests


def url_scanner(url: URL) -> dict:
    """Perform comprehensive security scan."""
    scanner = URLScanner(url)
    return scanner.scan_url()


def validate_url_batch(urls: List[str], check_security: bool = False) -> Dict[str, Dict]:
    """Validate multiple URLs at once."""
    results = {}
    for url in urls:
        try:
            url_obj = URL(url)
            result = {
                'valid': url_obj.is_valid(),
                'secure': url_obj.is_secure(),
                'protocol': url_obj.get_protocol(),
                'domain': url_obj.get_main_domain(),
                'tld': url_obj.get_tld()
            }
            if check_security:
                scanner = URLScanner(url_obj)
                security = scanner.scan_url()
                result['risk_score'] = security['OVERALL_RISK']['score']
                result['risk_level'] = security['OVERALL_RISK']['level']
            results[url] = result
        except Exception as e:
            results[url] = {'error': str(e)}
    return results


def check_ssl_cert(url: URL) -> Dict[str, Any]:
    """Check SSL certificate details."""
    try:
        hostname = urlparse(str(url)).netloc
        context = ssl.create_default_context()
        with socket.create_connection((hostname, 443), timeout=10) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                return {
                    'valid': True,
                    'issuer': dict(x[0] for x in cert['issuer']),
                    'subject': dict(x[0] for x in cert['subject']),
                    'expiry': cert['notAfter'],
                    'san': cert.get('subjectAltName', [])
                }
    except Exception as e:
        return {'valid': False, 'error': str(e)}


def is_url_alive(url: URL, timeout: int = 5) -> bool:
    """Check if URL is alive."""
    try:
        info = head(url, timeout=timeout)
        return info.get('exists', False)
    except:
        return False


def is_link_alive(link: str, timeout: int = 5) -> bool:
    """Check if link is alive."""
    try:
        r = get(link, timeout=timeout, allow_redirects=True)
        return r.status_code == 200
    except requests.RequestException:
        return False