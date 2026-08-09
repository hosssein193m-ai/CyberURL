from .URL import URL
from .request import Request
from .Cookie import Cookie
from .Security import URLScanner
from typing import Dict, Any, Optional, Union, List
import os
import time
from functools import wraps
from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib.parse import unquote, urljoin, urlparse
import hashlib
import json
import datetime
from html.parser import HTMLParser
try:
    from selenium.webdriver.chrome.options import Options
    from selenium.common.exceptions import TimeoutException
    from selenium.webdriver.support.ui import WebDriverWait
    from selenium import webdriver
    from selenium.webdriver.support import expected_conditions as EC
    from selenium.webdriver.common.by import By
    import requests
    from bs4 import BeautifulSoup
except ImportError:
    pass

def get_url_info(url: str, key: Optional[str] = None) -> Dict[str, Any] | Any:
    """
    Get comprehensive information about a URL.
    
    Args:
        url (str): The URL to analyze
        key (str, optional): Specific key to extract from the info dictionary.
                             If None, returns the entire dictionary.
    
    Returns:
        Dict[str, Any] | Any: Full info dictionary or specific value
    
    Examples:
        >>> info = get_url_info("https://example.com/blog/post/1")
        >>> info['protocol']
        'https'
        >>> get_url_info("https://example.com", "tld")
        'com'
    """
    url_obj = URL(url)
    
    info = {
        "url": url_obj.normalize(),
        "address": url_obj.address(),
        "protocol": url_obj.get_protocol(),
        "scheme": url_obj.url_parse.scheme,
        "netloc": url_obj.url_parse.netloc,
        "path": url_obj.url_parse.path,
        "params": url_obj.url_parse.params,
        "query": url_obj.url_parse.query,
        "fragment": url_obj.url_parse.fragment,
        "tld": url_obj.get_tld(),
        "path_parts": url_obj.path_url2(),
        "extension": url_obj.get_extension(),
        "base_url": url_obj.get_base_url(),
        "components": url_obj.get_components(),
        "is_www": url_obj.is_www(),
        "is_valid": url_obj.is_valid(),
        "is_secure": url_obj.is_secure(),
        "validate_url": url_obj.validate_url()
    }
    
    if key is None:
        return info
    return info.get(key)


def get_url_stats(url: str) -> Dict[str, Any]:
    """
    Retrieve statistical information and metrics from a URL.
    
    This function analyzes a URL and returns various statistics including
    length, security status, validity, presence of components (www, domain,
    protocol), path depth, number of query parameters, and fragment presence.
    
    Args:
        url (str): The URL string to analyze
        
    Returns:
        Dict[str, Any]: Dictionary containing URL statistics with the following keys:
            - length (int): Total length of the URL string
            - path_depth (int): Number of non-empty path segments
            - params_count (int): Number of query parameters
            - is_secure (bool): Whether the URL uses HTTPS/WSS/FTPS
            - is_valid (bool): Whether the URL has both scheme and netloc
            - is_www (bool): Whether the URL contains 'www'
            - has_fragment (bool): Whether the URL has a fragment/anchor
            - has_protocol (bool): Whether the URL has a scheme/protocol
            - has_domain (bool): Whether the URL has a network location
            - has_path (bool): Whether the URL has a path (non-empty and not just '/')
            - has_query (bool): Whether the URL has query parameters
            - tld (str): Top-Level Domain extracted from the URL
            - extension (str): File extension from the URL path
    
    Examples:
        >>> stats = get_url_stats("https://www.example.com/blog/post/1?page=2&limit=10#comments")
        >>> print(stats['length'])          # 58
        >>> print(stats['path_depth'])      # 3
        >>> print(stats['params_count'])    # 2
        >>> print(stats['has_fragment'])    # True
        >>> print(stats['tld'])             # 'com'
        >>> print(stats['extension'])       # ''
        
        >>> stats = get_url_stats("example.com")
        >>> print(stats['has_protocol'])    # False
        >>> print(stats['has_domain'])      # True
        >>> print(stats['is_secure'])       # False
        >>> print(stats['tld'])             # 'com'
        
        >>> stats = get_url_stats("https://example.com/images/photo.jpg")
        >>> print(stats['extension'])       # 'jpg'
        >>> print(stats['path_depth'])      # 2
        >>> print(stats['has_path'])        # True
        
    Notes:
        - This function creates a URL object internally and uses its methods
        - Query parameters are parsed using urllib.parse.parse_qs
        - Path depth excludes empty segments (e.g., '//' is ignored)
        - The 'extension' is extracted from the last path segment if it contains a dot
    """
    # Create URL object for analysis
    url_obj = URL(url)
    parsed = url_obj.url_parse
    
    # Calculate number of query parameters
    from urllib.parse import parse_qs
    query_params = parse_qs(parsed.query)
    params_count = len(query_params)
    
    # Calculate path depth (number of non-empty path segments)
    path_parts = url_obj.path_url2()
    path_depth = len(path_parts)
    
    return {
        # Basic information
        "length": len(url),
        "path_depth": path_depth,
        "params_count": params_count,
        
        # Boolean status flags
        "is_secure": url_obj.is_secure(),
        "is_valid": url_obj.is_valid(),
        "is_www": url_obj.is_www(),
        "has_fragment": bool(parsed.fragment),
        "has_protocol": bool(parsed.scheme),
        "has_domain": bool(parsed.netloc),
        "has_path": bool(parsed.path and parsed.path != '/'),
        "has_query": bool(parsed.query),
        
        # Additional useful information
        "tld": url_obj.get_tld(),
        "extension": url_obj.get_extension(),
    }


def compare_domains(url1: URL, url2: URL) -> Dict[str, Any]:
    """
    Compare two URLs and return comprehensive domain information.
    
    This function analyzes and compares the domains of two URLs, determining
    whether they share the same main domain, if one is a subdomain of the other,
    or if they are completely different domains.
    
    Args:
        url1 (str): First URL to compare
        url2 (str): Second URL to compare
        
    Returns:
        Dict[str, Any]: Dictionary containing domain comparison results with the
            following keys:
            - are_same (bool): Whether both URLs share the same main domain
            - domain1 (str): Main domain extracted from the first URL
            - domain2 (str): Main domain extracted from the second URL
            - relationship (str): Relationship type - one of:
                * 'same': Both URLs have the same main domain
                * 'different': URLs have different main domains
            - details (dict): Additional information including:
                * is_subdomain (bool): Whether either URL is a subdomain
                * subdomain_parts_1 (list): Subdomain parts from first URL
                * subdomain_parts_2 (list): Subdomain parts from second URL
                * main_domain (str): The common main domain (if same)
    
    Examples:
        >>> compare_domains("https://blog.example.com", "https://example.com")
        {
            'are_same': True,
            'domain1': 'example.com',
            'domain2': 'example.com',
            'relationship': 'same',
            'details': {
                'is_subdomain': True,
                'subdomain_parts_1': ['blog'],
                'subdomain_parts_2': [],
                'main_domain': 'example.com'
            }
        }
        
        >>> compare_domains("https://api.github.com", "https://github.com")
        {
            'are_same': True,
            'domain1': 'github.com',
            'domain2': 'github.com',
            'relationship': 'same',
            'details': {
                'is_subdomain': True,
                'subdomain_parts_1': ['api'],
                'subdomain_parts_2': [],
                'main_domain': 'github.com'
            }
        }
        
        >>> compare_domains("https://google.com", "https://bing.com")
        {
            'are_same': False,
            'domain1': 'google.com',
            'domain2': 'bing.com',
            'relationship': 'different',
            'details': {}
        }
        
        >>> compare_domains("https://news.bbc.co.uk", "https://www.bbc.co.uk")
        {
            'are_same': True,
            'domain1': 'bbc.co.uk',
            'domain2': 'bbc.co.uk',
            'relationship': 'same',
            'details': {
                'is_subdomain': True,
                'subdomain_parts_1': ['news'],
                'subdomain_parts_2': ['www'],
                'main_domain': 'bbc.co.uk'
            }
        }
        
    Notes:
        - Uses get_main_domain() to extract the main domain (second-level + TLD)
        - Handles subdomains by comparing the full netloc vs the main domain
        - TLD with multiple parts (e.g., .co.uk) are handled correctly
        - The 'relationship' field currently only returns 'same' or 'different'
        - Future enhancements could add 'subdomain_of' or 'parent_of' relationships
    """
    # Create URL objects for both URLs
    url1 = URL(url1)
    url2 = URL(url2)
    
    # Extract main domains (second-level + TLD)
    domain1 = url1.get_main_domain()
    domain2 = url2.get_main_domain()
    
    # Get full network locations for subdomain detection
    netloc1 = url1.url_parse.netloc
    netloc2 = url2.url_parse.netloc
    
    # Initialize result dictionary
    result = {
        'are_same': domain1 == domain2,
        'domain1': domain1,
        'domain2': domain2,
        'relationship': 'different',
        'details': {}
    }
    
    # If domains are the same, add detailed information
    if domain1 == domain2:
        result['relationship'] = 'same'
        result['details'] = {
            # Check if either URL has subdomains
            'is_subdomain': netloc1 != domain1 or netloc2 != domain2,
            # Extract subdomain parts (remove main domain from netloc)
            'subdomain_parts_1': netloc1.replace(f'.{domain1}', '').split('.') if netloc1 != domain1 else [],
            'subdomain_parts_2': netloc2.replace(f'.{domain2}', '').split('.') if netloc2 != domain2 else [],
            'main_domain': domain1
        }
    
    return result


def get(url: str | URL, *args, **kwargs) -> Union[requests.Response, Any]:
    """
    Send a GET request to the specified URL and return the response.
    
    This is a convenience function that creates a Request object and
    executes a GET request with automatic retry logic.
    
    Args:
        url (str): The URL to send the request to
        *args: Additional positional arguments passed to fetch_url()
        **kwargs: Additional keyword arguments passed to fetch_url()
            - timeout (int): Request timeout in seconds (default: 30)
            - headers (dict): Custom HTTP headers
            - allow_redirects (bool): Whether to follow redirects (default: True)
            - stream (bool): Whether to stream the response (default: False)
    
    Returns:
        Request: The Request object with response data
    
    Raises:
        URLError: If the URL is invalid
        TimeoutError: If the request times out
        ConnectionError: If connection fails
        ClientError: For HTTP 4xx client errors
        ServerError: For HTTP 5xx server errors
    
    Examples:
        >>> response = get("https://api.example.com/data")
        >>> print(response.status_code)
        200
        >>> 
        >>> # With custom headers and timeout
        >>> response = get(
        ...     "https://api.example.com/data",
        ...     headers={'Authorization': 'Bearer token'},
        ...     timeout=10
        ... )
    """
    if isinstance(url, URL):
        url_obj = url
    else:
        url_obj = URL(url)
    req = Request(url_obj)
    return req.fetch_url(*args, **kwargs)


def get2(url: str | URL, *args, **kwargs) ->  Union[requests.Response, Any]:
    """
    Send a customizable HTTP request to the specified URL.
    
    This is a more flexible version of get() that supports different HTTP methods
    (GET, POST, PUT, DELETE, PATCH, HEAD, OPTIONS) with custom configurations.
    
    Args:
        url (str): The URL to send the request to
        *args: Additional positional arguments passed to execute_request()
        **kwargs: Additional keyword arguments passed to execute_request()
            - method (str): HTTP method (GET, POST, PUT, DELETE, etc.)
            - headers (dict): Custom HTTP headers
            - proxies (dict): Proxy configuration
            - auth (tuple): Basic authentication (username, password)
            - data (dict): Form data payload
            - json_data (dict): JSON data payload
            - timeout (int): Request timeout in seconds (default: 30)
            - stream (bool): Whether to stream the response (default: False)
            - allow_redirects (bool): Whether to follow redirects (default: True)
    
    Returns:
         Union[requests.Response, Any]: The Request object with response data
    
    Raises:
        URLError: If the URL is invalid
        TimeoutError: If the request times out
        ConnectionError: If connection fails
        ClientError: For HTTP 4xx client errors
        ServerError: For HTTP 5xx server errors
        ValueError: If the HTTP method is unsupported
    
    Examples:
        >>> # POST request with JSON data
        >>> response = get2(
        ...     "https://api.example.com/users",
        ...     method="POST",
        ...     json_data={"name": "John", "email": "john@example.com"}
        ... )
        >>> print(response.status_code)
        201
        >>> 
        >>> # PUT request with authentication
        >>> response = get2(
        ...     "https://api.example.com/users/1",
        ...     method="PUT",
        ...     auth=("user", "pass"),
        ...     data={"name": "John Updated"}
        ... )
        >>> 
        >>> # DELETE request
        >>> response = get2(
        ...     "https://api.example.com/users/1",
        ...     method="DELETE"
        ... )
    """
    if isinstance(url, URL):
        url_obj = url
    else:
        url_obj = URL(url)
    req = Request(url_obj)
    return req.execute_request(*args, **kwargs)


def cookie_url(value) -> Cookie:
    """
    Create a Cookie object from various input types.
    
    This is a convenience wrapper around the Cookie class that handles
    different input formats and returns a properly initialized Cookie object.
    
    Args:
        value: Input data that can be:
            - URL: Fetches cookies from the URL
            - Cookie: Copies from another Cookie instance
            - requests.Response: Extracts cookies from a Response
            - http.client.HTTPResponse: Extracts cookies from an HTTP response
            - dict: Uses as-is
            - str: Parses cookie string (e.g., "name=value; session=123")
            - list: List of tuples, dicts, or cookie strings
    
    Returns:
        Cookie: A Cookie instance containing the parsed cookies
    
    Raises:
        TypeError: If the input type is not supported
    
    Examples:
        >>> # From URL
        >>> cookies = cookie_url("https://example.com")
        >>> 
        >>> # From string
        >>> cookies = cookie_url("session=abc123; theme=dark")
        >>> 
        >>> # From dictionary
        >>> cookies = cookie_url({"session": "abc123", "theme": "dark"})
        >>> 
        >>> # From response
        >>> response = get("https://example.com")
        >>> cookies = cookie_url(response)
        >>> 
        >>> # Access cookies
        >>> print(cookies.get("session"))
        'abc123'
        >>> print(cookies.to_string())
        'session=abc123; theme=dark'
    """
    # If it's a URL string, create a URL object first
    if isinstance(value, str) and (value.startswith('http://') or value.startswith('https://')):
        url_obj = URL(value)
        return Cookie(url_obj)
    
    # Otherwise, pass the value directly to Cookie
    return Cookie(value)


def url_scanner(url: URL) -> dict:
    """
    Perform a comprehensive security scan on a URL.
    
    This function creates a URLScanner instance and runs all security checks,
    returning a detailed report of potential risks and vulnerabilities.
    
    Args:
        url (str): The URL to scan for security threats
    
    Returns:
        dict: Complete security scan results including:
            - timestamp: ISO format scan timestamp
            - url: Original scanned URL
            - url_info: Parsed URL components
            - PROTOCOLS: Protocol analysis
            - DOMAIN_EXTENSIONS: Suspicious TLD analysis
            - LENGTH: URL length analysis
            - SPECIAL_CHARS: Special character analysis
            - IP_ADDRESS: IP address detection
            - PHISHING_KEYWORDS: Phishing keyword detection
            - SUBDOMAINS: Subdomain analysis
            - HTTPS: HTTPS security status
            - PORT: Port analysis
            - QUERY_PARAMS: Query parameter analysis
            - SHORTENED_URL: URL shortening detection
            - URL_HASH: Cryptographic hashes
            - EXPIRY: Domain expiry information
            - OVERALL_RISK: Aggregated risk assessment
            - summary: Executive summary with recommendations
    
    Examples:
        >>> result = url_scanner("https://example.com")
        >>> print(result['OVERALL_RISK']['level'])
        'LOW'
        >>> print(result['summary']['is_safe'])
        True
        >>> 
        >>> # Check for phishing keywords
        >>> result = url_scanner("http://phishing.top/secure-login")
        >>> print(result['PHISHING_KEYWORDS']['found_keywords'])
        ['secure', 'login']
        >>> print(result['OVERALL_RISK']['level'])
        'HIGH'
        >>> 
        >>> # Get detailed risk factors
        >>> result = url_scanner("http://192.168.1.1/admin")
        >>> print(result['IP_ADDRESS']['has_ip'])
        True
        >>> print(result['IP_ADDRESS']['private_ips'])
        ['192.168.1.1']
    
    Notes:
        - This function performs 14 different security checks
        - Results are cached for performance optimization
        - The OVERALL_RISK section provides a weighted risk score
        - Risk levels: LOW (<30), MEDIUM (30-49), HIGH (50-69), CRITICAL (≥70)
        - The summary provides actionable recommendations
    """
    scanner = URLScanner(url)
    return scanner.scan_url()


def get_cookies_from_url(url: URL) -> dict:
    """
    Extract cookies from a URL by making a request.
    
    This is a convenience function that fetches cookies from a URL
    and returns them as a dictionary.
    
    Args:
        url (str): The URL to fetch cookies from
    
    Returns:
        dict: Dictionary of cookies extracted from the URL
    
    Examples:
        >>> cookies = get_cookies_from_url("https://example.com")
        >>> print(cookies.get('session'))
        'abc123'
    """
    cookie_obj = cookie_url(url)
    return cookie_obj.to_dict()


def get_json(url: URL, *args, **kwargs) -> dict:
    """
    Send GET request and automatically parse JSON response.
    
    Returns:
        dict: Parsed JSON data
        
    Raises:
        ValueError: If response is not valid JSON
    """
    response = get(url, *args, **kwargs)
    try:
        return response.json()
    except AttributeError:
        import json
        return json.loads(response.text)


def post_json(url: URL, data: dict, *args, **kwargs) -> dict:
    """Send POST request with JSON data and return parsed response."""
    response = get2(url, method="POST", json_data=data, *args, **kwargs)
    return response.json()


def save_url(url: URL, name_file: str, size: int = 8192) -> bool:
    """
    Downloads a single file using streaming to prevent high memory consumption.
    
    Args:
        link (str): The str of the file to download.
        name_file (str): Destination filename for the downloaded file.
        size (int): Chunk size in bytes for streaming. Defaults to 8192.
    
    Returns:
        bool: True if download succeeded, False otherwise.
    
    Examples:
        >>> success = save_url("https://example.com/image.jpg", "local_image.jpg")
        >>> success
        True
    """
    try:
        with Request.execute_request(url, stream=True) as r:
            r.raise_for_status() 
            with open(name_file, "wb") as f:
                for chunk in r.iter_content(chunk_size=size):
                    if chunk: 
                        f.write(chunk)
        return True
    except Exception as e:
        print(e)
        return False
    

def download_file(url: URL, filename: str = None, chunk_size: int = 8192, 
                  progress: bool = False, **kwargs) -> str:
    """
    Download a file from URL with progress bar support.
    
    Args:
        url: File URL
        filename: Save as (default: from URL)
        chunk_size: Download chunk size
        progress: Show progress bar (requires tqdm)
    
    Returns:
        str: Saved file path
    """
    
    # Extract filename from URL if not provided
    if not filename:
        filename = unquote(os.path.basename(URL(url).path_url2()[-1]))
        if not filename:
            filename = "download"
    
    req = Request(url)
    response = req.fetch_url(stream=True, **kwargs)
    
    total_size = int(response.headers.get('content-length', 0))
    
    with open(filename, 'wb') as f:
        if progress:
            try:
                from tqdm import tqdm
                with tqdm(total=total_size, unit='B', unit_scale=True) as pbar:
                    for chunk in response.iter_content(chunk_size=chunk_size):
                        if chunk:
                            f.write(chunk)
                            pbar.update(len(chunk))
            except ImportError:
                # Fallback without progress
                for chunk in response.iter_content(chunk_size=chunk_size):
                    if chunk:
                        f.write(chunk)
        else:
            for chunk in response.iter_content(chunk_size=chunk_size):
                if chunk:
                    f.write(chunk)
    
    return filename


def batch_get(urls: List[str], max_workers: int = 5, 
              return_errors: bool = False, **kwargs) -> Dict[str, Any]:
    """
    Send multiple GET requests in parallel.
    
    Args:
        urls: List of URLs
        max_workers: Maximum concurrent requests
        return_errors: Include errors in results
        **kwargs: Passed to fetch_url()
    
    Returns:
        Dict: {url: response_or_error}
    """
    
    results = {}
    
    def fetch_single(url):
        try:
            req = Request(URL(url))
            return url, req.fetch_url(**kwargs), None
        except Exception as e:
            return url, None, str(e)
    
    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        futures = {executor.submit(fetch_single, url): url for url in urls}
        
        for future in as_completed(futures):
            url, response, error = future.result()
            if error and not return_errors:
                continue
            results[url] = response if not error else error
    
    return results


def get_urls(urls : list, func = get, *args , **kwargs):
    for url in urls:
        yield func(url, *args , **kwargs)

def retry_on_failure(max_retries: int = 3, backoff: float = 1.0,
                     exceptions: tuple = (Exception,)):
    """
    Decorator for automatic retry on failure.
    
    Example:
        @retry_on_failure(max_retries=3)
        def unstable_function():
            return get("https://unstable-api.com")
    """
    
    def decorator(func):
        @wraps(func)
        def wrapper(*args, **kwargs):
            for attempt in range(max_retries + 1):
                try:
                    return func(*args, **kwargs)
                except exceptions as e:
                    if attempt == max_retries:
                        raise
                    wait_time = backoff * (2 ** attempt)
                    print(f"⚠️ Attempt {attempt+1} failed, waiting {wait_time}s...")
                    time.sleep(wait_time)
            return None
        return wrapper
    return decorator


def smart_parse(url: URL, **kwargs) -> Dict[str, Any]:
    """
    Automatically detect and parse response content.
    
    Returns:
        Dict with:
        - 'type': 'json', 'html', 'xml', 'binary', 'text'
        - 'data': Parsed data
        - 'headers': Response headers
    """
    
    req = Request(url)
    response = req.fetch_url(**kwargs)
    
    content_type = response.headers.get('content-type', '').lower()
    result = {
        'type': 'text',
        'data': None,
        'headers': dict(response.headers),
        'status_code': response.status_code
    }
    
    if 'application/json' in content_type:
        result['type'] = 'json'
        result['data'] = response.json()
    elif 'text/html' in content_type:
        result['type'] = 'html'
        result['data'] = response.text
    elif 'application/xml' in content_type or 'text/xml' in content_type:
        result['type'] = 'xml'
        result['data'] = response.text
    elif 'image/' in content_type:
        result['type'] = 'binary'
        result['data'] = response.content
    else:
        result['data'] = response.text
    
    return result


def cached_get(url: str, ttl: int = 300, cache_dir: str = ".cache", **kwargs):
    """
    GET request with local file caching.
    
    Args:
        url: Request URL
        ttl: Cache lifetime in seconds (default: 5 minutes)
        cache_dir: Directory for cache files
    """
    os.makedirs(cache_dir, exist_ok=True)
    cache_key = hashlib.md5(url.encode()).hexdigest()
    cache_file = os.path.join(cache_dir, cache_key)
    
    # Check cache
    if os.path.exists(cache_file):
        with open(cache_file, 'r') as f:
            cache_data = json.load(f)
            if time.time() - cache_data['timestamp'] < ttl:
                return cache_data['response']
    
    # Fetch fresh data
    response = get(url, **kwargs)
    
    # Save to cache
    cache_data = {
        'timestamp': time.time(),
        'response': response.text
    }
    with open(cache_file, 'w') as f:
        json.dump(cache_data, f)
    
    return response


def expand_url(short_url: URL, timeout: int = 10) -> str:
    """Expand shortened URL to its original."""
    req = Request(short_url)
    response = req.fetch_url(allow_redirects=True, timeout=timeout)
    return response.url


def shorten_url(long_url: str, service: str = "tinyurl") -> str:
    """Shorten URL using free services."""
    services = {
        "tinyurl": "https://tinyurl.com/api-create.php?url={}",
        "isgd": "https://is.gd/create.php?format=simple&url={}",
    }
    service_url = services.get(service)
    if not service_url:
        raise ValueError(f"Service must be one of: {list(services.keys())}")
    

    req = Request(URL(service_url.format(long_url)))
    response = req.fetch_url()
    return response.text.strip()


def validate_url_batch(urls: List[str], check_security: bool = False) -> Dict[str, Dict]:
    """
    Validate multiple URLs at once.
    
    Args:
        urls: List of URLs to validate
        check_security: Also perform security scan
    
    Returns:
        Dict with validation results for each URL
    """
    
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


def get_redirect_chain(url: URL, max_redirects: int = 10) -> Dict[str, Any]:
    """
    Follow redirect chain and return all intermediate URLs.
    
    Args:
        url: Starting URL
        max_redirects: Maximum redirects to follow
    
    Returns:
        Dict with chain history and final URL
    """
    
    chain = []
    current_url = url
    status_codes = []
    
    for i in range(max_redirects + 1):
        try:
            # Use requests directly to get redirect history
            response = get2(current_url, allow_redirects=False, timeout=10)
            status_codes.append(response.status_code)
            chain.append(current_url)
            
            if response.status_code in (301, 302, 303, 307, 308):
                location = response.headers.get('Location')
                if not location:
                    break
                # Handle relative redirects
                if location.startswith('/'):
                    from urllib.parse import urljoin
                    current_url = urljoin(current_url, location)
                else:
                    current_url = location
            else:
                # Final destination
                chain.append(response.url if hasattr(response, 'url') else current_url)
                break
                
        except Exception as e:
            return {
                'chain': chain,
                'error': str(e),
                'status_codes': status_codes,
                'final_url': current_url
            }
    
    return {
        'chain': chain,
        'status_codes': status_codes,
        'final_url': current_url if chain else url,
        'redirect_count': len(chain) - 1
    }


def calculate_url_similarity(url1 : URL, url2 : URL) -> float:
    """Calculate similarity score between two URLs (0-1)."""
    score = 0
    # Compare components with weights
    if url1.get_protocol() == url2.get_protocol():
        score += 0.2
    if url1.get_main_domain() == url2.get_main_domain():
        score += 0.3
    if url1.url_parse.path == url2.url_parse.path:
        score += 0.3
    if url1.url_parse.query == url2.url_parse.query:
        score += 0.1
    if url1.url_parse.fragment == url2.url_parse.fragment:
        score += 0.1
    return score


def compare_urls(url1: URL, url2: URL, deep: bool = True) -> Dict[str, Any]:
    """
    Comprehensive URL comparison.
    
    Args:
        url1: First URL
        url2: Second URL
        deep: Include detailed component comparison
    
    Returns:
        Dict with comparison results
    """
    
    result = {
        'same_protocol': url1.get_protocol() == url2.get_protocol(),
        'same_domain': url1.get_main_domain() == url2.get_main_domain(),
        'same_path': url1.url_parse.path == url2.url_parse.path,
        'same_query': url1.url_parse.query == url2.url_parse.query,
        'same_fragment': url1.url_parse.fragment == url2.url_parse.fragment,
    }
    
    result['identical'] = all([
        result['same_protocol'],
        result['same_domain'],
        result['same_path'],
        result['same_query'],
        result['same_fragment']
    ])
    
    if deep:
        result['details'] = {
            'url1_components': url1.get_components(),
            'url2_components': url2.get_components(),
            'similarity_score': calculate_url_similarity(url1, url2)
        }
    
    return result


def extract_links(html: str, base_url: str = None, 
                  filter_internal: bool = False) -> List[Dict[str, str]]:
    """
    Extract all links from HTML content.
    
    Args:
        html: HTML content
        base_url: Base URL for resolving relative links
        filter_internal: Only return internal links
    
    Returns:
        List of dicts with link info
    """
    
    class LinkExtractor(HTMLParser):
        def __init__(self):
            super().__init__()
            self.links = []
            
        def handle_starttag(self, tag, attrs):
            if tag in ('a', 'link', 'img', 'script'):
                for attr, value in attrs:
                    if attr == 'href' or (tag == 'img' and attr == 'src'):
                        self.links.append({
                            'tag': tag,
                            'attr': attr,
                            'url': value,
                            'text': '' if tag != 'a' else None
                        })
    
    parser = LinkExtractor()
    parser.feed(html)
    
    links = parser.links
    
    # Resolve relative URLs
    if base_url:
        for link in links:
            link['absolute_url'] = urljoin(base_url, link['url'])
            link['is_internal'] = urlparse(base_url).netloc == urlparse(link['absolute_url']).netloc
    
    # Filter if needed
    if filter_internal and base_url:
        links = [l for l in links if l.get('is_internal', False)]
    
    return links


def head(url: URL, **kwargs) -> Dict[str, Any]:
    """
    Send HEAD request to check URL status without downloading content.
    
    Returns:
        Dict with status, headers, and metadata
    """
    
    req = Request(url)
    try:
        response = req.execute_request(method="HEAD", **kwargs)
        return {
            'status': response.status_code,
            'exists': 200 <= response.status_code < 400,
            'content_type': response.headers.get('content-type'),
            'content_length': response.headers.get('content-length'),
            'last_modified': response.headers.get('last-modified'),
            'headers': dict(response.headers)
        }
    except Exception as e:
        return {
            'status': None,
            'exists': False,
            'error': str(e)
        }


def guess_encoding(content: bytes, html: str = None) -> str:
    """
    Guess character encoding of content.
    
    Args:
        content: Raw bytes
        html: HTML content (optional, for meta tag detection)
    
    Returns:
        str: Detected encoding
    """
    try:
        import chardet
    except ImportError:
        return "This feature requires chardet."
    # First try from HTML meta tag
    if html:
        import re
        meta_match = re.search(r'<meta[^>]+charset=["\']?([^"\'>]+)', html)
        if meta_match:
            encoding = meta_match.group(1).lower()
            # Validate encoding
            try:
                content.decode(encoding)
                return encoding
            except (UnicodeDecodeError, LookupError):
                pass
    
    # Use chardet for detection
    detected = chardet.detect(content)
    if detected and detected['confidence'] > 0.7:
        return detected['encoding'] or 'utf-8'
    
    return 'utf-8'


def create_shortcut(url: URL, name: str, save_dir: str = ".shortcuts") -> str:
    """
    Create a named shortcut for a URL.
    
    Args:
        url: Target URL
        name: Shortcut name
        save_dir: Directory to store shortcuts
    
    Returns:
        str: Path to shortcut file
    """
    
    os.makedirs(save_dir, exist_ok=True)
    shortcut_file = os.path.join(save_dir, f"{name}.json")
    
    shortcut = {
        'name': name,
        'url': url,
        'created': str(datetime.datetime.now()),
        'domain': url.get_main_domain()
    }
    
    with open(shortcut_file, 'w') as f:
        json.dump(shortcut, f, indent=2)
    
    return shortcut_file


def list_shortcuts(save_dir: str = ".shortcuts") -> List[Dict]:
    """List all saved shortcuts."""
    
    shortcuts = []
    if not os.path.exists(save_dir):
        return shortcuts
    
    for file in os.listdir(save_dir):
        if file.endswith('.json'):
            with open(os.path.join(save_dir, file), 'r') as f:
                shortcuts.append(json.load(f))
    
    return shortcuts


def stream_url(url: URL, callback: callable, chunk_size: int = 8192, **kwargs):
    """
    Stream URL content and process each chunk with a callback.
    
    Args:
        url: Target URL
        callback: Function to process each chunk
        chunk_size: Size of each chunk
    
    Example:
        >>> def save_chunk(chunk):
        ...     with open("file.mp4", "ab") as f:
        ...         f.write(chunk)
        >>> stream_url("https://example.com/video.mp4", save_chunk)
    """
    req = Request(url)
    response = req.fetch_url(stream=True, **kwargs)
    
    for chunk in response.iter_content(chunk_size=chunk_size):
        if chunk:
            callback(chunk)


def is_url_alive(url: URL, timeout: int = 5) -> bool:
    """
    Check if a URL is alive (returns 2xx or 3xx status).
    
    Returns:
        bool: True if URL is reachable
    """
    try:
        info = head(url, timeout=timeout)
        return info.get('exists', False)
    except:
        return False
    

def get_domain_age(url: URL) -> Dict[str, Any]:
    """
    Estimate domain age using WHOIS (requires python-whois).
    
    Returns:
        Dict with creation_date, expiration_date, and age in days
    """
    try:
        import whois
        domain = url.get_main_domain()
        w = whois.whois(domain)
        
        if w.creation_date:
            if isinstance(w.creation_date, list):
                creation_date = w.creation_date[0]
            else:
                creation_date = w.creation_date
            
            age = (datetime.datetime.now() - creation_date).days
            return {
                'domain': domain,
                'creation_date': creation_date,
                'expiration_date': w.expiration_date,
                'age_days': age,
                'is_young': age < 30  # کمتر از ۳۰ روز
            }
    except ImportError:
        return {"ImportError":"This feature requires whois."}
    except:
        return {'error': 'WHOIS lookup failed'}
    return {'error': 'No WHOIS data available'}


def url_to_qrcode(url: URL, filename: str = "qrcode.png", size: int = 300):
    """
    Generate QR code for a URL.
    
    Requires: pip install qrcode[pil]
    """
    try:
        import qrcode
        qr = qrcode.QRCode(
            version=1,
            box_size=10,
            border=4,
        )
        qr.add_data(str(url))
        qr.make(fit=True)
        img = qr.make_image(fill_color="black", back_color="white")
        img.save(filename)
        return filename
    except ImportError:
        return "QR code generation requires qrcode library"
    

def screenshot_url(url: URL, filename: str = "screenshot.png", width: int = 1280, height: int = 720):
    """
    Take screenshot of a URL.
    
    Requires: pip install selenium webdriver-manager
    """
    try:
        from webdriver_manager.chrome import ChromeDriverManager
        
        options = Options()
        options.add_argument("--headless")
        options.add_argument(f"--window-size={width},{height}")
        
        driver = webdriver.Chrome(ChromeDriverManager().install(), options=options)
        driver.get(str(url))
        driver.save_screenshot(filename)
        driver.quit()
        return filename
    except (ImportError, NameError):
        return "Screenshot requires selenium and webdriver-manager"


def open_page_url(url : URL, options : Options = None) -> webdriver.Chrome | str:
    try:  
        if options is None:
            driver = webdriver.Chrome(options = options)
        else:
            driver = webdriver.Chrome(options = options)
        return driver.get(str(url))
    except NameError:
        return "Need a library selenium"
    

def soup_url(url: str, 
            parser: str = "html.parser",
            *kwargs) -> BeautifulSoup | str:
    try:
        request = get(url , *kwargs)
        soup = BeautifulSoup(request.text , parser)
        return soup
    except NameError:
        return "Need a library BeautifulSoup"
    

def chrome(
        headless: bool = False,
        service_path: str = None, 
        proxy : Optional[str] = None,
        user_agent: Optional[str] = None,
        incognito: bool = False,
        lang: str = "en-US",
        disable_images: bool = False,
        disable : bool = True) -> webdriver.Chrome:
    """Runs a Chrome browser instance with customizable options using Selenium.

    This function allows fine-grained control over the Chrome browser's behavior
    for automated tasks, web scraping, or testing. It supports headless mode,
    proxy configuration, custom user agents, incognito mode, language settings,
    disabling images, and disabling various browser features like extensions
    and notifications.

    Args:
        headless (bool, optional): If True, runs the browser in headless mode.
            Defaults to False. In headless mode, Chrome runs without a GUI,
            which is useful for servers or automated tasks where a visible
            browser window is not needed. It also sets a default window size
            (1920x1080) and includes arguments for optimal headless operation
            (--disable-gpu, --no-sandbox, --disable-dev-shm-usage).
        service_path (Optional[str], optional): The absolute path to the
            ChromeDriver executable. If provided, Selenium will use this specific
            ChromeDriver. If None, Selenium will try to find ChromeDriver in the
            system's PATH or manage it automatically. Defaults to None.
        proxy (Optional[str], optional): A proxy server address to use for
            the browser. Format should be 'ip_address:port' or a full proxy str.
            Example: '127.0.0.1:8080' or 'http://user:pass@host:port'.
            Defaults to None.
        user_agent (Optional[str], optional): A custom User-Agent string to
            set for the browser. This allows the browser to mimic a specific
            browser or device. If None, the default User-Agent will be used.
            Defaults to None.
        incognito (bool, optional): If True, launches the browser in incognito
            (private browsing) mode. In this mode, browsing history, cookies,
            and site data are not saved locally after the session ends.
            Defaults to False.
        lang (str, optional): The language to set for the browser's UI and
            content negotiation. Format is typically 'language-REGION', e.g.,
            'en-US' for US English, 'fa-IR' for Persian (Iran). Defaults to
            "en-US".
        disable_images (bool, optional): If True, tells the browser not to
            load images. This can significantly speed up page loading and
            reduce bandwidth usage, which is beneficial for scraping tasks
            where only the HTML structure or text content is needed.
            Defaults to False.
        disable (bool, optional): If True, disables common browser features
            that might interfere with automated tasks or add overhead. This
            includes disabling extensions, blocking notifications, and
            disabling popup blocking. Defaults to True.

    Returns:
        Chrome: An instance of the Selenium Chrome WebDriver configured with
            the specified options.

    Raises:
        Any exceptions raised by the Selenium WebDriver during initialization.

    Example:
        >>> # Basic headless Chrome instance
        >>> driver = chrome(criterion=True)
        >>> driver.get("https://www.example.com")
        >>> print(driver.title)
        'Example Domain'
        >>> driver.quit()

        >>> # Chrome with proxy, custom user agent, and Persian language
        >>> driver = chrome(
        ...     proxy="127.0.0.1:8080",
        ...     user_agent="Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/127.0.0.0 Safari/537.36",
        ...     lang="fa-IR",
        ...     disable_images=True
        ... )
        >>> driver.get("https://www.example.com")
        >>> driver.quit()

        >>> # Chrome instance using a specific ChromeDriver path
        >>> driver = chrome(service_path="/usr/local/bin/chromedriver")
        >>> driver.quit()
    """    
    try:
        chrome_options = Options()
        
        if headless:
            chrome_options.add_argument("--headless")
            chrome_options.add_argument("--disable-gpu")  
            chrome_options.add_argument("--window-size=1920,1080") 
            chrome_options.add_argument("--no-sandbox")
            chrome_options.add_argument("--disable-dev-shm-usage")   

        if proxy:
            chrome_options.add_argument(f'--proxy-server={proxy}')

        if user_agent:
            chrome_options.add_argument(f"user-agent={user_agent}")

        if incognito:
            chrome_options.add_argument("--incognito")

        if lang:
            chrome_options.add_argument(f"--lang={lang}")

        if disable:
            chrome_options.add_argument("--disable-extensions")
            chrome_options.add_argument("--disable-notifications")
            chrome_options.add_argument("--disable-popup-blocking")

        if disable_images:
            prefs = {
                "profile.managed_default_content_settings.images": 2
            }
            chrome_options.add_experimental_option("prefs", prefs)

        if service_path:
            service = Service(executable_path=service_path)
            return webdriver.Chrome(service=service, options=chrome_options)
        
        else:
            return webdriver.Chrome(options=chrome_options)
    except NameError:
        return "Need a library selenium"
    

def parse_sitemap(sitemap_url: URL, **kwargs) -> List[str]:
    """
    Parse XML sitemap and extract all URLs.
    
    Requires: pip install defusedxml
    """
    try:
        import defusedxml.ElementTree as ET
        response = get(sitemap_url, **kwargs)
        root = ET.fromstring(response.text)
        
        namespace = {'ns': 'http://www.sitemaps.org/schemas/sitemap/0.9'}
        urls = []
        
        for loc in root.findall('.//ns:loc', namespace):
            urls.append(loc.text)
        
        # Check if it's a sitemap index (contains other sitemaps)
        if not urls and root.find('.//ns:sitemap', namespace) is not None:
            for loc in root.findall('.//ns:sitemap/ns:loc', namespace):
                urls.extend(parse_sitemap(loc.text, **kwargs))
        
        return urls
    except Exception as e:
        return {'error': str(e)}


def javascript(url: URL) -> BeautifulSoup:
    """
    Fetch HTML content from a str using JavaScript rendering.
    
    This function provides a standalone way to fetch web pages that
    require JavaScript execution. It uses a headless Chrome browser
    to render the page completely before parsing it with BeautifulSoup.
    
    Args:
        url (str): The str to fetch with JavaScript rendering.
    
    Returns:
        BeautifulSoup: Parsed HTML content of the rendered page.
    
    Note:
        This function does NOT use caching. Each call will fetch
        the page fresh. For caching, use the DiskCache class instead.
    
    Example:
        >>> # Fetch a JavaScript-rendered page
        >>> soup = javascript("https://example.com")
        >>> print(soup.find_all("div"))  # All divs including those rendered by JS
        
        >>> # Use with BeautifulSoup methods
        >>> titles = soup.find_all("h2")
        >>> for title in titles:
        ...     print(title.text)
    
    See Also:
        DiskCache.javascript(): Cached version of this functionality
    """
    try:
        driver = chrome(criterion=True)
        try:
            driver.get(str(url))
            html = driver.page_source
            soup = BeautifulSoup(html, "html.parser")
        finally:
            driver.quit()
        return soup   
    except NameError:
        return "Need a library BeautifulSoup and selenium"    


def javascript_pro(
    url: URL,
    wait_for_load: bool = True,
    timeout: int = 30,
    scroll_to_bottom: bool = False,
    scroll_pause: float = 1.0,
    wait_for_element: Optional[tuple] = None,
    custom_scripts: Optional[List[str]] = None,
    proxy: Optional[str] = None,
    user_agent: Optional[str] = None,
    headless: bool = True,
    viewport_size: tuple = (1920, 1080),
    save_screenshot: Optional[str] = None,
    execute_async: bool = False,
    return_driver: bool = False,
) -> BeautifulSoup:
    """
    Load a dynamic web page using Selenium (Chrome) and return its rendered HTML.

    This helper opens the given str in a Chrome browser, optionally waits for the page
    to load, can scroll to trigger lazy-loaded content, can execute custom JavaScript
    snippets, and can wait for a specific element to appear. Finally, it parses the
    resulting page source into a BeautifulSoup object.

    Parameters
    ----------
    url : str
        The str of the page to load.

    wait_for_load : bool, default=True
        If True, the function waits for the presence of the <body> element to confirm
        that the basic page structure is available.

    timeout : int, default=30
        Maximum number of seconds to wait for Selenium conditions (e.g., element presence).
        Also used as the WebDriverWait timeout for waits inside the function.

    scroll_to_bottom : bool, default=False
        If True, repeatedly scrolls to the bottom of the page until the document height
        stops changing, which can trigger infinite scroll / lazy loading.
        After reaching the bottom, it scrolls back to the top.

    scroll_pause : float, default=1.0
        Delay (in seconds) between scroll steps when scroll_to_bottom is enabled.

    wait_for_element : Optional[tuple], default=None
        A Selenium locator tuple to wait for a specific element.
        Example: (By.CSS_SELECTOR, ".product-title")
        The function will wait until the element is present or a TimeoutException occurs.

    custom_scripts : Optional[List[str]], default=None
        A list of JavaScript code strings to execute after the initial page load.
        Each string is executed via driver.execute_script() or driver.execute_async_script()
        depending on execute_async.

    proxy : Optional[str], default=None
        Proxy server address for Chrome, e.g. 'http://127.0.0.1:8080'.
        If provided, it will be passed to Chrome via --proxy-server.

    user_agent : Optional[str], default=None
        User-Agent string to set for Chrome. If not provided, a default Chrome UA is used.

    headless : bool, default=True
        If True, runs Chrome in headless mode (no visible browser window).

    viewport_size : tuple, default=(1920, 1080)
        Browser window size as (width, height).

    save_screenshot : Optional[str], default=None
        If provided, saves a screenshot to the given file path after optional waits/scripts
        are performed.

    execute_async : bool, default=False
        If True, custom_scripts are executed using driver.execute_async_script(script).
        If False, they are executed using driver.execute_script(script).

    return_driver : bool, default=False
        If True, returns the Selenium WebDriver instance instead of returning BeautifulSoup.
        In that case, the caller is responsible for closing the driver (e.g., driver.quit()).

    Returns
    -------
    BeautifulSoup
        Parsed HTML of the final rendered page (when return_driver=False).

    selenium.webdriver.Chrome
        The Chrome WebDriver instance (when return_driver=True).

    Raises
    ------
    Exception
        Re-raises any unexpected exception that occurs during page loading or processing.
        Selenium-specific timeout errors during waits are handled internally for the
        <body> and wait_for_element steps (logged as warnings).

    Notes
    -----
    - This function is designed for pages that require JavaScript rendering.
    - If the page uses lazy loading, enabling scroll_to_bottom can improve extraction quality.
    - For best results, consider providing wait_for_element to ensure the target content is present.
    - Be careful with network conditions and timeouts for slow pages.

    Examples
    --------
    >>> soup = javascript_pro("https://example.com", scroll_to_bottom=True)
    >>> title = soup.find("title").get_text(strip=True)

    >>> from selenium.webdriver.common.by import By
    >>> soup = javascript_pro(
    ...     "https://example.com/product/123",
    ...     wait_for_element=(By.CSS_SELECTOR, ".price"),
    ...     headless=True
    ... )
    >>> price = soup.select_one(".price").get_text(strip=True)

    >>> driver = javascript_pro("https://example.com", return_driver=True)
    >>> # ... use driver ...
    >>> driver.quit()
    """
    try:
        chrome_options = Options()
        
        if headless:
            chrome_options.add_argument("--headless")
            chrome_options.add_argument("--disable-gpu")
        
        chrome_options.add_argument(f"--window-size={viewport_size[0]},{viewport_size[1]}")
        chrome_options.add_argument("--no-sandbox")
        chrome_options.add_argument("--disable-dev-shm-usage")
        chrome_options.add_argument("--disable-blink-features=AutomationControlled")
        chrome_options.add_experimental_option("excludeSwitches", ["enable-automation"])
        chrome_options.add_experimental_option('useAutomationExtension', False)
        
        chrome_options.add_argument("--disable-extensions")
        chrome_options.add_argument("--disable-images")
        chrome_options.add_argument("--disable-javascript")
        chrome_options.add_argument("--disable-popup-blocking")
        chrome_options.add_argument("--disable-notifications")
        
        if proxy:
            chrome_options.add_argument(f'--proxy-server={proxy}')
        
        # User-Agent
        if user_agent:
            chrome_options.add_argument(f'user-agent={user_agent}')
        else:
            chrome_options.add_argument('user-agent=Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36')
        
        driver = webdriver.Chrome(options=chrome_options)
        wait = WebDriverWait(driver, timeout)
        
        try:
            driver.get(url)
            time.sleep(15)          
            if wait_for_load:
                time.sleep(2)  
                try:
                    wait.until(EC.presence_of_element_located((By.TAG_NAME, "body")))
                except TimeoutException:
                    print("Page load failed")
            
            if custom_scripts:
                for script in custom_scripts:
                    try:
                        if execute_async:
                            driver.execute_async_script(script)
                        else:
                            driver.execute_script(script)
                    except Exception as e:
                        print(f"Error executing script: {e}")
            
            if scroll_to_bottom:
                last_height = driver.execute_script("return document.body.scrollHeight")
                while True:
                    driver.execute_script("window.scrollTo(0, document.body.scrollHeight);")
                    time.sleep(scroll_pause)
                    new_height = driver.execute_script("return document.body.scrollHeight")
                    if new_height == last_height:
                        break
                    last_height = new_height
                driver.execute_script("window.scrollTo(0, 0);")
                time.sleep(0.5)
            
            if wait_for_element:
                try:
                    wait.until(EC.presence_of_element_located(wait_for_element))
                except TimeoutException:
                    print(f"Element {wait_for_element} not found")
            
            if save_screenshot:
                driver.save_screenshot(save_screenshot)
            
            if return_driver:
                return driver
            
            html = driver.page_source
            soup = BeautifulSoup(html, "html.parser")
            
            return soup
            
        except Exception as e:
            print(f"Error loading page: {e}")
            raise
        finally:
            if not return_driver:
                driver.quit()
    except NameError:
        return "Need a library BeautifulSoup and selenium"       


def get_url_metadata(url: URL, **kwargs) -> Dict[str, Any]:
    """
    Extract metadata (title, description, Open Graph, etc.) from URL.
    
    Requires: pip install beautifulsoup4
    """
    try:
        response = get(url, **kwargs)
        soup = BeautifulSoup(response.text, 'html.parser')
        
        metadata = {
            'title': soup.title.string if soup.title else None,
            'description': None,
            'og_title': None,
            'og_description': None,
            'og_image': None,
            'keywords': None,
            'canonical': None,
        }
        
        # Meta tags
        for meta in soup.find_all('meta'):
            if meta.get('name') == 'description':
                metadata['description'] = meta.get('content')
            elif meta.get('name') == 'keywords':
                metadata['keywords'] = meta.get('content')
            elif meta.get('property') == 'og:title':
                metadata['og_title'] = meta.get('content')
            elif meta.get('property') == 'og:description':
                metadata['og_description'] = meta.get('content')
            elif meta.get('property') == 'og:image':
                metadata['og_image'] = meta.get('content')
        
        # Canonical link
        canonical = soup.find('link', {'rel': 'canonical'})
        if canonical:
            metadata['canonical'] = canonical.get('href')
        
        return metadata
    except ImportError:
        return "Metadata extraction requires beautifulsoup4"


def is_link_alive(link: str, timeout: int = 5) -> bool: 
    try:
        r = get(link, timeout=timeout, allow_redirects=True)
        return r.status_code == 200
    except requests.RequestException:
        return False


def download_batch(urls: List[str], dest_dir: str = ".", max_workers: int = 3, **kwargs) -> List[str]:
    """Download multiple files in parallel."""
    os.makedirs(dest_dir, exist_ok=True)
    downloaded = []
    
    def download_one(url):
        try:
            filename = os.path.join(dest_dir, unquote(os.path.basename(URL(url).path_url2()[-1])))
            if not filename or filename == dest_dir:
                filename = os.path.join(dest_dir, hashlib.md5(url.encode()).hexdigest())
            return download_file(url, filename, **kwargs)
        except Exception as e:
            print(f"❌ Failed: {url} - {e}")
            return None
    
    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        results = executor.map(download_one, urls)
        downloaded = [r for r in results if r]
    
    return downloaded


def check_ssl_cert(url: URL) -> Dict[str, Any]:
    """Check SSL certificate details of a URL."""
    import ssl
    import socket
    from urllib.parse import urlparse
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


def get_page_links(url: URL, filter_pattern: str = None, **kwargs) -> List[str]:
    """Get all links from a page with optional regex filter."""
    soup = soup_url(url, **kwargs)
    links = [a.get('href') for a in soup.find_all('a', href=True)]
    
    if filter_pattern:
        import re
        pattern = re.compile(filter_pattern)
        links = [l for l in links if pattern.search(l)]
    
    return links
