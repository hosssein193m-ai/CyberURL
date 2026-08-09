from .URL import URL
from .request import Request
from .Cookie import Cookie
from .Security import URLScanner
from typing import Dict, Any, Optional, Union
try:
    import requests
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
    obj1 = URL(url1)
    obj2 = URL(url2)
    
    # Extract main domains (second-level + TLD)
    domain1 = obj1.get_main_domain()
    domain2 = obj2.get_main_domain()
    
    # Get full network locations for subdomain detection
    netloc1 = obj1.url_parse.netloc
    netloc2 = obj2.url_parse.netloc
    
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


def get(url: str, *args, **kwargs) -> Union[requests.Response, Any]:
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
    url_obj = URL(url)
    req = Request(url_obj)
    return req.fetch_url(*args, **kwargs)


def get2(url: str, *args, **kwargs) ->  Union[requests.Response, Any]:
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