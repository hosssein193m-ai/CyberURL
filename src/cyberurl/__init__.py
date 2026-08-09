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

