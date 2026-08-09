"""
Utile - Utility Functions for CyberURL
=======================================
A comprehensive collection of utility functions for working with URLs,
HTTP requests, HTML parsing, Selenium automation, and more.
"""

# Core functions
from .core import get, get2, head, get_urls, smart_parse

# Parsing functions
from .parsing import get_url_info, get_url_stats

# Download functions
from .download import download_file, save_url, stream_url, download_batch

# Selenium tools
from .selenium_tools import chrome, javascript, javascript_pro, open_page_url

# HTML tools
from .html_tools import soup_url, extract_links, get_url_metadata, get_page_links

# Security functions
from .security import url_scanner, validate_url_batch, check_ssl_cert, is_url_alive, is_link_alive

# Cache functions
from .cache import cached_get, clear_cache, get_cache_stats

# Shortcuts
from .shortcuts import create_shortcut, list_shortcuts, get_shortcut, delete_shortcut

# URL utilities
from .url_utils import compare_domains, compare_urls, calculate_url_similarity, get_redirect_chain, normalize_url

# Encoding
from .encoding import guess_encoding, detect_encoding_from_headers

# QR Code
from .qrcode_tools import url_to_qrcode, url_to_qrcode_base64

# Sitemap
from .sitemap import parse_sitemap, parse_sitemap_index

# WHOIS
from .whois_tools import get_domain_age, check_domain_availability

# Cookie tools
from .cookie_tools import cookie_url, get_cookies_from_url, cookies_to_string, parse_cookie_header

# Batch functions
from .batch import batch_get, batch_head, batch_validate

# Decorators
from .decorators import retry_on_failure

# JSON tools
from .json_tools import get_json, post_json, put_json, patch_json, delete_json

# Screenshot tools
from .screenshot_tools import screenshot_url, screenshot_url_with_selenium

__all__ = [
    # Core
    'get', 'get2', 'head', 'get_urls', 'smart_parse',
    # Parsing
    'get_url_info', 'get_url_stats',
    # Download
    'download_file', 'save_url', 'stream_url', 'download_batch',
    # Selenium
    'chrome', 'javascript', 'javascript_pro', 'open_page_url',
    # HTML
    'soup_url', 'extract_links', 'get_url_metadata', 'get_page_links',
    # Security
    'url_scanner', 'validate_url_batch', 'check_ssl_cert', 'is_url_alive', 'is_link_alive',
    # Cache
    'cached_get', 'clear_cache', 'get_cache_stats',
    # Shortcuts
    'create_shortcut', 'list_shortcuts', 'get_shortcut', 'delete_shortcut',
    # URL utils
    'compare_domains', 'compare_urls', 'calculate_url_similarity', 'get_redirect_chain', 'normalize_url',
    # Encoding
    'guess_encoding', 'detect_encoding_from_headers',
    # QR Code
    'url_to_qrcode', 'url_to_qrcode_base64',
    # Sitemap
    'parse_sitemap', 'parse_sitemap_index',
    # WHOIS
    'get_domain_age', 'check_domain_availability',
    # Cookie
    'cookie_url', 'get_cookies_from_url', 'cookies_to_string', 'parse_cookie_header',
    # Batch
    'batch_get', 'batch_head', 'batch_validate',
    # Decorators
    'retry_on_failure',
    # JSON
    'get_json', 'post_json', 'put_json', 'patch_json', 'delete_json',
    # Screenshot
    'screenshot_url', 'screenshot_url_with_selenium'
]