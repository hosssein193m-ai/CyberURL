"""
CyberURL - Advanced URL Handling Library
=====================================
A comprehensive library for parsing, manipulating, and validating URLs
with HTTP request capabilities.

This package provides a robust set of tools for working with URLs including:
- URL parsing and component extraction
- Domain and TLD analysis
- Path manipulation and modification
- HTTP request handling
- Comprehensive validation
- Error handling for various HTTP and connection scenarios
- Security scanning and risk assessment
- Cookie management
- Request handling with retry logic

Modules:
    URL: Main URL handling class
    errors: Exception classes for HTTP, SSL, connection, and URL errors
    constants: HTTP status codes, protocols, and error mappings
    Security: URL security scanner and risk assessment
    Cookie: HTTP cookie handling
    request: Advanced HTTP request handler
"""

# ============================================================================
# IMPORTS
# ============================================================================
from .errors import (
    RedirectError,          # Exception for HTTP 3xx redirect errors
    ClientError,            # Exception for HTTP 4xx client errors
    ServerError,            # Exception for HTTP 5xx server errors
    SSLError,               # Exception for SSL/TLS related errors
    ConnectionError,        # Exception for network connection errors
    URLError,               # Exception for URL parsing and format errors
    HTTPError,              # Exception for general HTTP protocol errors
    ContentTooShortError,   # Exception for incomplete content downloads
    TimeoutError,           # Exception for request timeout errors
    RequestError,           # Exception for general request-related errors
    http_error,             # Function to handle HTTP status codes
    raise_http_error        # Function to raise appropriate HTTP exceptions
)

from .URL import URL         # Main URL handling class

from .constants import (
    protocols,               # List of supported protocols
    http_errors,             # HTTP error status codes mapping
    http                     # Complete HTTP status codes mapping
)

from .utile import (
    compare_domains,         # Compare two URLs and return domain information
    get_url_info,            # Get comprehensive information about a URL
    get_url_stats,           # Retrieve statistical information from a URL
    cookie_url,              # Create a Cookie object from various input types
    get,                     # Send a GET request with automatic retry logic
    get2,                    # Send a customizable HTTP request
    get_cookies_from_url,    # Extract cookies from a URL
    url_scanner              # Perform a comprehensive security scan on a URL
)

from .Security import URLScanner   # URL security scanner class

from .Cookie import Cookie         # HTTP cookie handling class

from .request import Request       # Advanced HTTP request handler class


# ============================================================================
# PACKAGE METADATA
# ============================================================================
__version__ = "1.0.0"
__author__ = None
__description__ = "Advanced URL handling library with HTTP capabilities"
__license__ = "MIT"


# ============================================================================
# PUBLIC API
# ============================================================================
__all__ = [
    # Main classes
    'URL',                   # Base URL handling class
    'url',                   # Extended URL class with security scanning
    'Request',               # HTTP request handler with retry logic
    'Cookie',                # HTTP cookie management
    'URLScanner',            # URL security scanner
    
    # Exception classes
    'RedirectError',         # HTTP 3xx redirect errors
    'ClientError',           # HTTP 4xx client errors
    'ServerError',           # HTTP 5xx server errors
    'SSLError',              # SSL/TLS related errors
    'ConnectionError',       # Network connection errors
    'URLError',              # URL parsing and format errors
    'HTTPError',             # General HTTP protocol errors
    'ContentTooShortError',  # Incomplete content downloads
    'TimeoutError',          # Request timeout errors
    'RequestError',          # General request-related errors
    
    # Utility functions
    'http_error',            # Handle HTTP status codes
    'raise_http_error',      # Raise appropriate HTTP exceptions
    'compare_domains',       # Compare two URLs
    'get_url_info',          # Get URL information
    'get_url_stats',         # Get URL statistics
    'get',                   # Simple GET request
    'get2',                  # Customizable HTTP request
    'cookie_url',            # Create Cookie object
    'url_scanner',           # Security scan URL
    'get_cookies_from_url',  # Extract cookies from URL
    
    # Constants
    'protocols',             # List of supported protocols
    'http_errors',           # HTTP error codes
    'http'                   # Complete HTTP status codes
]


class url(URL, URLScanner):
    """
    Extended URL class that combines URL handling with security scanning capabilities.
    
    This class inherits from both URL and URLScanner, providing a unified interface
    for URL manipulation and security analysis. It allows you to parse, modify,
    and scan URLs for potential security threats in one convenient class.
    
    The class combines all the functionality of the URL class for parsing and
    manipulating URLs with the comprehensive security scanning capabilities of
    the URLScanner class.
    
    Attributes:
        Inherits all attributes from URL class and URLScanner class.
    
    Examples:
        >>> # Create a URL object with security scanning capabilities
        >>> u = url("https://example.com")
        >>> 
        >>> # Use URL methods
        >>> u.get_protocol()
        'https'
        >>> u.get_main_domain()
        'example.com'
        >>> 
        >>> # Use security scanning methods
        >>> scan_result = u.scan_url()
        >>> print(scan_result['OVERALL_RISK']['level'])
        'LOW'
        >>> 
        >>> # Check if the URL is secure
        >>> u.is_secure()
        True
        >>> 
        >>> # Perform a security scan
        >>> result = u.scan_url()
        >>> print(f"Risk Score: {result['OVERALL_RISK']['score']}")
        Risk Score: 0
        
        >>> # Chain methods
        >>> u = url("https://example.com/path/to/file")
        >>> print(u.get_main_domain())  # 'example.com'
        >>> print(u.get_extension())    # ''
        >>> scan = u.scan_url()
        >>> print(scan['url_info']['domain'])
        'example.com'
    """
    
    def __init__(self, url: str):
        """
        Initialize a url instance with security scanning capabilities.
        
        This constructor initializes both the URL base class and the
        URLScanner functionality, providing a complete URL handling
        and security analysis solution.
        
        Args:
            url (str): The URL string to handle and analyze
            
        Raises:
            URLError: If the URL is invalid or empty
            
        Examples:
            >>> u = url("https://example.com/path?q=1")
            >>> u.url
            'https://example.com/path?q=1'
            >>> u.get_protocol()
            'https'
            >>> u.domain
            'example.com'
        """
        # Initialize URL base class
        URL.__init__(self, url)
        
        # Initialize URLScanner explicitly
        URLScanner.__init__(self, url)
        
        # Additional attribute for caching scan results
        self._scan_cache = None
    
    def full_scan(self) -> dict:
        """
        Perform a complete security scan and return detailed results.
        
        This is a convenience method that calls scan_url() and adds
        additional URL information to the scan results.
        
        Returns:
            dict: Complete scan results including URL information and security analysis
                with the following additional fields:
                - main_domain: The main domain (second-level + TLD)
                - tld: Top-Level Domain
                - extension: File extension from path
                - is_secure: Whether HTTPS is used
                - is_valid: Whether the URL is valid
                - is_www: Whether 'www' is present
                - protocol: The protocol scheme
                - base_url: The base URL (scheme + netloc)
                - path_parts: List of path components
                - components: All URL components as a dictionary
                - normalized_url: Normalized version of the URL
            
        Examples:
            >>> u = url("https://example.com/blog/post/1")
            >>> results = u.full_scan()
            >>> results['url_info']['main_domain']
            'example.com'
            >>> results['url_info']['tld']
            'com'
            >>> results['OVERALL_RISK']['is_safe']
            True
        """
        # Get the scan results from URLScanner
        scan_results = self.scan_url()
        
        # Add additional URL information to the results
        scan_results['url_info'].update({
            'main_domain': self.get_main_domain(),
            'tld': self.get_tld(),
            'extension': self.get_extension(),
            'is_secure': self.is_secure(),
            'is_valid': self.is_valid(),
            'is_www': self.is_www(),
            'protocol': self.get_protocol(),
            'base_url': self.get_base_url(),
            'path_parts': self.path_url2(),
            'components': self.get_components(),
            'normalized_url': self.normalize()
        })
        
        # Cache the results
        self._scan_cache = scan_results
        return scan_results
    
    def quick_check(self) -> dict:
        """
        Perform a quick security check focusing on critical risk factors.
        
        This method provides a faster, lighter security assessment that
        checks only the most critical risk factors. It's useful for
        real-time or high-volume URL checking.
        
        Returns:
            dict: Quick security assessment results with:
                - risk_level (str): Overall risk level (LOW, MEDIUM, HIGH, CRITICAL)
                - is_safe (bool): Whether the URL is considered safe
                - risk_score (int): Numerical risk score (0-100)
                - critical_issues (list): List of critical issues found
                - warnings (list): List of warnings
                - total_issues (int): Total number of issues found
                - quick_check (bool): Always True to indicate quick check
            
        Examples:
            >>> u = url("https://example.com")
            >>> quick = u.quick_check()
            >>> print(quick['risk_level'])
            'LOW'
            >>> print(quick['is_safe'])
            True
            >>> print(quick['critical_issues'])
            []
            
            >>> u2 = url("http://suspicious.top/login")
            >>> quick = u2.quick_check()
            >>> print(quick['risk_level'])
            'HIGH'
            >>> print(quick['warnings'])
            ['Suspicious domain', 'Phishing keywords']
        """
        # Get full scan results
        full_scan = self.scan_url()
        risk = full_scan['OVERALL_RISK']
        
        # Extract critical issues (score >= 20)
        critical_factors = [f for f in risk['details'] if f['score'] >= 20]
        # Extract warning issues (10 <= score < 20)
        warning_factors = [f for f in risk['details'] if 10 <= f['score'] < 20]
        
        return {
            'risk_level': risk['level'],
            'is_safe': risk['is_safe'],
            'risk_score': risk['score'],
            'critical_issues': [f['factor'] for f in critical_factors],
            'warnings': [f['factor'] for f in warning_factors],
            'total_issues': len(risk['factors']),
            'quick_check': True
        }
    
    def is_malicious(self) -> bool:
        """
        Determine if the URL is potentially malicious.
        
        A URL is considered malicious if:
        - Risk level is CRITICAL or HIGH
        - Risk score is 50 or higher
        
        Returns:
            bool: True if the URL is considered malicious, False otherwise
            
        Examples:
            >>> u = url("https://example.com")
            >>> u.is_malicious()
            False
            
            >>> u2 = url("http://malicious.top/phishing/login")
            >>> u2.is_malicious()
            True
            
            >>> u3 = url("https://192.168.1.1/admin")
            >>> u3.is_malicious()
            True
        """
        scan = self.scan_url()
        risk = scan['OVERALL_RISK']
        
        # Consider malicious if risk level is CRITICAL or HIGH
        # or if risk score is 50 or higher
        return risk['level'] in ['CRITICAL', 'HIGH'] or risk['score'] >= 50
    
    def get_risk_factors(self) -> list:
        """
        Get a list of all identified risk factors for the URL.
        
        Returns:
            list: List of risk factor names identified during scanning.
                Returns empty list if no risk factors were found.
            
        Examples:
            >>> u = url("https://suspicious.top/login")
            >>> factors = u.get_risk_factors()
            >>> print(factors)
            ['Suspicious domain', 'Phishing keywords']
            >>> 
            >>> u2 = url("https://example.com")
            >>> print(u2.get_risk_factors())
            []
        """
        scan = self.scan_url()
        return scan['OVERALL_RISK']['factors']
    
    def get_security_summary(self) -> dict:
        """
        Get a comprehensive security summary of the URL.
        
        This method provides a concise but comprehensive overview of
        the URL's security status, combining key findings from all
        security checks into an easy-to-read summary.
        
        Returns:
            dict: Security summary with the following keys:
                - url (str): The URL being analyzed
                - risk_level (str): Overall risk level
                - risk_score (int): Numerical risk score
                - is_safe (bool): Safety status
                - secure_protocol (bool): Whether HTTPS is used
                - suspicious_extension (bool): Whether suspicious TLD is present
                - ip_address (bool): Whether IP address is used
                - phishing_keywords (list): Detected phishing keywords
                - subdomain_count (int): Number of subdomains
                - has_query_params (bool): Whether query parameters exist
                - is_shortened (bool): Whether URL is shortened
                - recommendations (str): Safety recommendations
                - scan_timestamp (str): When the scan was performed
                - total_issues (int): Total number of issues found
            
        Examples:
            >>> u = url("https://example.com")
            >>> summary = u.get_security_summary()
            >>> print(summary['risk_level'])
            'LOW'
            >>> print(summary['is_safe'])
            True
            >>> print(summary['secure_protocol'])
            True
            >>> print(summary['recommendations'])
            '✅ This URL is relatively safe. However, always remain cautious.'
            
            >>> u2 = url("http://phishing.top/secure-login")
            >>> summary = u2.get_security_summary()
            >>> print(summary['phishing_keywords'])
            ['secure', 'login']
            >>> print(summary['suspicious_extension'])
            True
            >>> print(summary['recommendations'])
            '⚠️ This URL is high-risk. Exercise extreme caution and avoid if possible.'
        """
        scan = self.scan_url()
        risk = scan['OVERALL_RISK']
        
        # Extract key information from scan results
        protocol_info = scan.get('PROTOCOLS', {})
        domain_info = scan.get('DOMAIN_EXTENSIONS', {})
        phishing_info = scan.get('PHISHING_KEYWORDS', {})
        subdomain_info = scan.get('SUBDOMAINS', {})
        ip_info = scan.get('IP_ADDRESS', {})
        query_info = scan.get('QUERY_PARAMS', {})
        shortened_info = scan.get('SHORTENED_URL', {})
        
        return {
            'url': self.url,
            'risk_level': risk['level'],
            'risk_score': risk['score'],
            'is_safe': risk['is_safe'],
            'secure_protocol': protocol_info.get('is_secure', False),
            'suspicious_extension': domain_info.get('has_suspicious_extension', False),
            'ip_address': ip_info.get('has_ip', False),
            'phishing_keywords': phishing_info.get('found_keywords', []),
            'subdomain_count': subdomain_info.get('subdomain_count', 0),
            'has_query_params': query_info.get('has_params', False),
            'is_shortened': shortened_info.get('is_shortened', False),
            'recommendations': self._get_safety_recommendations(risk['level']),
            'scan_timestamp': scan.get('timestamp', ''),
            'total_issues': len(risk['factors'])
        }
    
    def _get_safety_recommendations(self, risk_level: str) -> str:
        """
        Get safety recommendations based on risk level.
        
        Args:
            risk_level (str): The assessed risk level
            
        Returns:
            str: Human-readable recommendation with emoji indicator
        """
        recommendations = {
            "CRITICAL": "🚫 This URL is extremely dangerous. Do NOT visit under any circumstances! Report it immediately.",
            "HIGH": "⚠️ This URL is high-risk. Exercise extreme caution and avoid if possible. Verify the source carefully.",
            "MEDIUM": "⚡ This URL has medium risk. Verify the source and content before visiting. Be cautious.",
            "LOW": "✅ This URL is relatively safe. However, always remain cautious and verify unexpected URLs."
        }
        return recommendations.get(risk_level, "Unknown risk level - please scan the URL again.")
    
    def get_scan_cache(self) -> dict:
        """
        Get the cached scan results if available.
        
        Returns:
            dict: Cached scan results, or None if no scan has been performed.
            
        Examples:
            >>> u = url("https://example.com")
            >>> u.scan_url()  # Perform scan
            >>> cached = u.get_scan_cache()
            >>> print(cached['OVERALL_RISK']['level'])
            'LOW'
        """
        return self._scan_cache
    
    def clear_cache(self) -> None:
        """
        Clear the cached scan results.
        
        This is useful when you want to force a fresh scan.
        
        Examples:
            >>> u = url("https://example.com")
            >>> u.scan_url()
            >>> u.clear_cache()
            >>> print(u.get_scan_cache())
            None
        """
        self._scan_cache = None
    
    def __repr__(self) -> str:
        """
        Return a formal string representation of the url object.
        
        Returns:
            str: Debug-friendly representation showing the url class and value
            
        Examples:
            >>> u = url("https://example.com")
            >>> repr(u)
            "url('https://example.com')"
        """
        return f"url('{self.url}')"
    
    def __str__(self) -> str:
        """
        Return a string representation of the URL.
        
        Returns:
            str: The URL as a string
            
        Examples:
            >>> u = url("https://example.com")
            >>> str(u)
            'https://example.com'
        """
        return self.url