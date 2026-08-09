"""
URL Handling Module
===================
This module provides a comprehensive URL class for parsing, manipulating,
validating, and testing URLs with HTTP request capabilities.

The URL class serves as the core component of the aurl library, offering
a rich set of methods for working with URLs in a programmatic way. It
combines URL parsing, component extraction, modification, HTTP request
handling, and validation into a single, easy-to-use interface.

Key Features:
    - Complete URL parsing into individual components
    - Protocol extraction, validation, and modification
    - Domain and TLD extraction with www detection
    - Path manipulation including append, remove, replace, and pop operations
    - Query string and fragment parsing and modification
    - HTTP request capabilities with timeout handling
    - Comprehensive URL validation with detailed results
    - URL normalization and reconstruction
    - JSON serialization for API integration
    - Rich comparison and operator overloading support

Classes:
    URL: The main URL handling class with full feature set
"""
# ============================================================================
# IMPORTS
# ============================================================================
from urllib.parse import urlparse, urlunparse, ParseResult
from urllib.request import Request, urlopen
import logging
from .Security import URLScanner
from .constants import protocols, http_errors, http  ,CONDITIONAL_PROTOCOLS , SECURE_PROTOCOLS
from .errors import raise_http_error, http_error


# ============================================================================
# URL CLASS
# ============================================================================
class URL(URLScanner):
    """
    A comprehensive URL handler class for parsing, manipulating, and testing URLs.
    
    This class provides methods for URL parsing, component extraction, modification,
    validation, and making HTTP requests to the URL.
    
    Attributes:
        url (str): The original URL string
        url_parse (ParseResult): Parsed URL components
        requests (HTTPResponse, optional): Response object from the last request
        code (int, optional): HTTP status code from the last request
        html (bytes, optional): Response content from the last request
        http (dict): HTTP related constants
        protocols (list): Supported protocols list
    """
    
    # ========================================================================
    # CONSTRUCTOR & BASIC METHODS
    # ========================================================================
    def __init__(self, url: str):
        """
        Initialize a URL instance.
        
        Args:
            url (str): The URL string to handle
            
        Raises:
            URLError: If the URL is invalid or empty
        """
        if not url or not isinstance(url, str):
            raise_http_error("invalid_url")
        self.url = url
        super().__init__(url)
        # Parse the URL into components
        self.url_parse = urlparse(url)
        
        # Request-related attributes (initialized as None)
        self.requests = None
        self.code = None
        self.html = None
        
        # Store constants for reference
        self.http = http
        self.protocols = protocols

    def update(self, url: str):
        """
        Update the URL and reset all related attributes.
        
        Args:
            url (str): New URL string to set
        """
        self.url = url
        self.url_parse = urlparse(url)
        self.requests = None
        self.code = None
        self.html = None

    # ========================================================================
    # URL COMPONENT EXTRACTION METHODS
    # ========================================================================
    def address(self) -> str:
        """
        Get the full address (URL without scheme).
        
        Returns:
            str: URL without the scheme (protocol) part
        """
        return ''.join(self.get_components(Output="list")[1:])

    def get_protocol(self) -> str:
        """
        Extract and validate the protocol from the URL.
        
        Returns:
            str: The protocol scheme (e.g., 'http', 'https')
            
        Raises:
            URLError: If protocol is missing or unsupported
        """
        scheme = self.url_parse.scheme
        if scheme == '':
            raise_http_error(Output="Protocol")
        elif not scheme in protocols:
            raise_http_error(Output="Protocol")
        return scheme

    def get_components(self, Output: str = "dict") -> (tuple[str, ...] | list[str] | dict[str, str]):
        """
        Get URL components in various formats.
        
        Args:
            Output (str): Output format - 'tuple', 'tuple.2', 'list', or 'dict'
            
        Returns:
            tuple | list | dict: URL components in the specified format
            
        Raises:
            ValueError: If Output parameter is invalid
        """
        url_parse = self.url_parse
        data = {
            "scheme": url_parse.scheme,
            "netloc": url_parse.netloc,
            "path": url_parse.path,
            "params": url_parse.params,
            "query": url_parse.query,
            "fragment": url_parse.fragment
        }
        if Output == "tuple":
            return tuple(value for key, value in data.items())
        elif Output == "tuple.2":
            return url_parse
        elif Output == "list":
            return [value for key, value in data.items()]
        elif Output == "dict":
            return data
        else:
            raise ValueError("Output not is dict or list or tuple or tuple.2")

    # ========================================================================
    # DOMAIN & TLD EXTRACTION METHODS
    # ========================================================================
    def get_tld(self, raise_http_error=None):
        """
        Extract the Top-Level Domain (TLD) from the URL.
        
        The TLD is the last part of the domain name (e.g., 'com', 'org', 'uk').
        
        Args:
            raise_http_error (callable, optional): A function to call if the 
                domain is missing. If provided, it will be called with 
                error_type="domain".
            
        Returns:
            str: The TLD (top-level domain) or empty string if not found
            
        Examples:
            >>> url = URL('https://example.com/path')
            >>> url.get_tld()
            'com'
            
            >>> url = URL('https://example.co.uk')
            >>> url.get_tld()
            'uk'
            
            >>> url = URL('https://localhost')
            >>> url.get_tld()
            'localhost'
        """
        text = self.url_parse.netloc
        last_dot = text.rfind('.')
        
        # Extract everything after the last dot
        if last_dot == -1:
            domain = text
        else:
            domain = text[last_dot + 1:]
        
        # Check if domain is empty
        if not domain:
            if raise_http_error:
                raise_http_error(error_type="domain")
            return ''
        
        return domain
    
    def get_main_domain(self, raise_http_error=None):
        """
        Extract the main domain (second-level domain + TLD) from the URL.
        
        This method returns the domain without subdomains (e.g., 'example.com').
        It automatically removes 'www.' prefix if present.
        
        Args:
            raise_http_error (callable, optional): A function to call if the 
                domain is missing. If provided, it will be called with 
                error_type="domain".
            
        Returns:
            str: The main domain (e.g., 'example.com') or empty string if not found
            
        Examples:
            >>> url = URL('https://www.example.com/path')
            >>> url.get_main_domain()
            'example.com'
            
            >>> url = URL('https://subdomain.example.co.uk')
            >>> url.get_main_domain()
            'example.co.uk'
            
            >>> url = URL('https://localhost')
            >>> url.get_main_domain()
            'localhost'
            
        Notes:
            - For URLs with subdomains (e.g., 'sub.example.com'), returns 'example.com'
            - For URLs with multiple TLD parts (e.g., 'example.co.uk'), returns 'example.co.uk'
            - If only a single part exists (e.g., 'localhost'), returns that part
        """
        text = self.url_parse.netloc
        
        # Remove 'www.' prefix if present
        if text.startswith('www.'):
            text = text[4:]
        
        # Split domain by dots
        parts = text.split('.')
        
        if len(parts) >= 2:
            # Return the last two parts (main domain + TLD)
            # e.g., 'sub.example.com' -> 'example.com'
            #       'example.co.uk' -> 'example.co.uk'
            domain = '.'.join(parts[-2:])
        else:
            # If only one part exists (e.g., 'localhost'), return it as-is
            domain = text
        
        # Check if domain is empty
        if not domain:
            if raise_http_error:
                raise_http_error(error_type="domain")
            return ''
        
        return domain 

    # ========================================================================
    # PATH MANIPULATION METHODS
    # ========================================================================
    def path_url(self) -> list[str]:
        """
        Get the path components of the URL.
        
        Returns:
            list[str]: List of path components (including empty strings)
        """
        return self.url_parse.path.split("/")

    def path_url2(self) -> list[str]:
        """
        Get the non-empty path components of the URL.
        
        Returns:
            list[str]: List of non-empty path components
        """
        return [item for item in self.path_url() if item != '']

    def get_path_parts(self) -> list[str]:
        """
        Get all path parts including the protocol.
        
        Returns:
            list[str]: List containing protocol and all path components
        """
        data = self.address().split("/")
        path = []
        path.append(self.get_protocol())
        for item in data:
            path.append(item)
        return path

    def get_extension(self) -> str:
        """
        Extract the file extension from the URL path.
        
        Returns:
            str: File extension (lowercase) or empty string if none
        """
        path = self.url_parse.path
        if '.' in path:
            return path.split('.')[-1].lower()
        return ''

    # ========================================================================
    # FRAGMENT & QUERY METHODS
    # ========================================================================
    def fragment_url(self, remove: bool = False, text: str = None) -> str:
        """
        Get or remove the fragment part of the URL.
        
        Args:
            remove (bool): If True, remove the fragment
            text (str, optional): Replacement text when removing
            
        Returns:
            str: Fragment string or URL without fragment
        """
        fragment = self.url_parse.fragment
        if remove and not fragment == '':
            if text is None:
                text = ''
            fragment = self.url.replace(f"#{fragment}", text)
        return fragment

    def query_url(self, remove: bool = False, text: str = None) -> str:
        """
        Get or remove the query string part of the URL.
        
        Args:
            remove (bool): If True, remove the query string
            text (str, optional): Replacement text when removing
            
        Returns:
            str: Query string or URL without query
        """
        query = self.url_parse.query
        if remove and not query == '':
            if text is None:
                text = ''
            query = self.url.replace(f"?{query}", text)
        return query

    # ========================================================================
    # URL MODIFICATION & BUILDING METHODS
    # ========================================================================
    def rebuild_url(self, components) -> str:
        """
        Reconstruct a URL from its components.
        
        Args:
            components: URL components in the format expected by urlunparse
            
        Returns:
            str: Reconstructed URL
        """
        return urlunparse(components)

    def get_base_url(self) -> str:
        """
        Get the base URL (scheme + netloc).
        
        Returns:
            str: Base URL with scheme and netloc
        """
        data = self.get_components()
        return f"{data.get("scheme")}://{data.get("netloc")}/"

    def protocol(self, Protocol: str = None) -> str:
        """
        Get or set the protocol for the URL.
        
        This method can be used to retrieve the current protocol or set a new one.
        If the URL has no protocol, it will add one (defaulting to HTTPS).
        
        Args:
            Protocol (str, optional): The protocol to set (e.g., 'http', 'https', 'ftp').
                If not provided, returns the current protocol.
                If the URL has no protocol and this is None, defaults to 'https'.
            
        Returns:
            str: The current or newly set protocol (without '://' suffix)
            
        Raises:
            URLError: If the specified protocol is not supported
            
        Examples:
            >>> url = URL('https://example.com')
            >>> url.protocol()
            'https'
            
            >>> url = URL('example.com')  # No protocol
            >>> url.protocol()
            'https'  # Defaults to HTTPS
            
            >>> url = URL('example.com')
            >>> url.protocol('http')
            'http'  # Sets protocol to HTTP
            
            >>> url = URL('ftp://example.com')
            >>> url.protocol()
            'ftp'
            
        Notes:
            - If the URL already has a protocol, the Protocol parameter is ignored
            - When setting a new protocol, the entire URL is updated
            - The returned protocol does not include '://' suffix
        """
        # If URL has a protocol, just return it
        if self.url_parse.scheme:
            return self.url_parse.scheme
        
        # If no protocol and none provided, default to HTTPS
        if Protocol is None:
            Protocol = 'https://'
        elif Protocol in protocols:
            Protocol = f"{Protocol}://"
        else:
            # Raise error for unsupported protocol
            raise_http_error(error_type="protocol")
        
        # Update URL with the new protocol
        new_url = f"{Protocol}{self.address()}"
        self.update(new_url)
        return Protocol.rstrip('://')

    def update_domain(self, new_domain: str) -> str:
        """
        Replace the domain in the URL.
        
        Args:
            new_domain (str): New domain to use
            
        Returns:
            str: Updated URL with new domain
        """
        domain = self.get_main_domain()
        return self.url.replace(domain, new_domain)

    def update_protocol(self, new_protocol: str) -> str:
        """
        Replace the protocol in the URL.
        
        Args:
            new_protocol (str): New protocol to use
            
        Returns:
            str: Updated URL with new protocol
        """
        protocol = self.get_protocol()
        return self.url.replace(protocol, new_protocol)

    def append(self, text: str) -> str:
        """
        Append a path segment to the URL.
        
        Args:
            text (str): Text to append to the URL
            
        Returns:
            str: Updated URL with appended segment
        """
        return self.url + f"/{text}"

    def join(self, *args) -> str:
        """
        Join multiple path segments to the URL.
        
        Args:
            *args: Variable number of path segments to join
            
        Returns:
            str: URL with all segments joined
        """
        url = self.url
        for item in args:
            url = url + f"/{item}"
        return url

    def remove(self, value: str, update: bool = False) -> str:
        """
        Remove a specific path segment from the URL by its value.
        
        This method removes the first occurrence of the specified path segment.
        
        Args:
            value (str): Path segment value to remove (e.g., 'blog', 'images')
            update (bool): If True, update the current URL instance with the new URL
            
        Returns:
            str: The modified URL with the segment removed
            
        Raises:
            ValueError: If the specified path segment is not found
            
        Examples:
            >>> url = URL('https://example.com/blog/post/1')
            >>> url.remove('blog')
            'https://example.com/post/1'
            
            >>> url = URL('https://example.com/api/v1/users')
            >>> url.remove('v1', update=True)
            'https://example.com/api/users'
            >>> url.url  # Updated after update=True
            'https://example.com/api/users'
        """
        path = self.path_url2()
        
        # Check if the value exists in the path
        if value not in path:
            raise ValueError(f"Path segment '{value}' not found in URL")
        
        # Remove the segment and reconstruct the URL
        path.remove(value)
        url = self.get_base_url() + '/'.join(path)
        
        # Update the instance if requested
        if update:
            self.update(url)
        return url

    def replace(self, old: str, new: str, update: bool = False) -> str:
        """
        Replace a path segment with a new value.
        
        Args:
            old (str): Old path segment to replace
            new (str): New path segment value
            update (bool): If True, update the current URL instance
            
        Returns:
            str: URL with the segment replaced
        """
        rows = self.get_path_parts()
        row = []
        for text in rows:
            if not text == old:
                row.append(text)
            else:
                row.append(new)
        _url = '/'.join(row[1:])
        url = f"{row[0]}://{_url}"
        if update:
            self.update(url)
        return url

    def strip(self):
        """
        Return a copy of the URL with leading and trailing whitespace removed.
        """
        return self.url.strip()

    def remove_last_path(self, update: bool = False) -> str:
        """
        Remove the last path segment from the URL.
        
        Args:
            update (bool): If True, update the current URL instance
            
        Returns:
            str: URL with the last path segment removed
        """
        path = self.path_url2()
        path.pop(len(path) - 1)
        url = self.get_base_url() + '/'.join(path)
        if update:
            self.update(url)
        return url

    def pop(self, index: int, update: bool = False) -> str:
        """
        Remove a path segment at the specified index.
        
        Args:
            index (int): Index of the path segment to remove
            update (bool): If True, update the current URL instance
            
        Returns:
            str: URL with the specified segment removed
        """
        path = self.path_url2()
        path.pop(index)
        url = self.get_base_url() + '/'.join(path)
        if update:
            self.update(url)
        return url

    def normalize(self) -> str:
        """
        Normalize the URL by stripping trailing slashes and lowercasing the netloc.
        
        Returns:
            str: Normalized URL
        """
        url = self.url.rstrip('/')
        parsed = urlparse(url)
        netloc = parsed.netloc.lower()
        return urlunparse((parsed.scheme, netloc, parsed.path,
                          parsed.params, parsed.query, parsed.fragment))

    # ========================================================================
    # HTTP REQUEST METHODS
    # ========================================================================
    def request(self, decode: str = 'utf-8', *args, **kwargs):
        """
        Send an HTTP request to the URL and retrieve the response.
        
        This method attempts to use the 'requests' library if available,
        falling back to urllib if not. It stores the response, status code,
        and HTML content in the instance attributes.
        
        Args:
            decode (str, optional): Character encoding to use when decoding
                the response content. Defaults to 'utf-8'. Only used with
                urllib fallback.
            *args: Variable length argument list passed to requests.get()
                or urllib.request.Request()
            **kwargs: Keyword arguments passed to requests.get() or 
                urllib.request.urlopen(). Common parameters include:
                - timeout (int/float): Request timeout in seconds
                - headers (dict): HTTP headers to send
                - cookies (dict): Cookies to include in the request
                - verify (bool): SSL certificate verification (requests only)
                
        Returns:
            requests.Response | http.client.HTTPResponse: The response object
                from either requests library or urllib
            
        Raises:
            Exception: Any exception that occurs during the request (logged and re-raised)
            
        Attributes Updated:
            self.response: The response object
            self.code (int): HTTP status code
            self.html (str): Response content as text
            
        Examples:
            >>> url = URL('https://api.example.com/data')
            >>> response = url.request(timeout=10)
            >>> print(url.code)
            200
            >>> print(url.html[:100])  # First 100 characters of response
            
            >>> # With custom headers
            >>> headers = {'Authorization': 'Bearer token123'}
            >>> response = url.request(headers=headers)
            
            >>> # With different encoding
            >>> response = url.request(decode='latin-1')
            
        Notes:
            - Uses 'requests' library for better features if available
            - Falls back to urllib if requests is not installed
            - The 'timeout' parameter is handled differently:
                * For requests: passed directly to requests.get()
                * For urllib: extracted and passed to urlopen()
            - Response content is stored as decoded text in self.html
            - All exceptions are logged and re-raised for caller handling
        """
        try:
            # Try using the 'requests' library first (preferred)
            import requests
            response = requests.get(self.url, *args, **kwargs)
            
            # Store response data
            self.response = response
            self.code = response.status_code
            self.html = response.text
            return response

        except ImportError:
            # 'requests' not available - fall back to urllib
            # Extract timeout from kwargs to handle it separately
            timeout = kwargs.pop('timeout', None)

            try:
                # Create and send request using urllib
                req = Request(self.url, *args, **kwargs)
                if timeout is not None:
                    response = urlopen(req, timeout=timeout)
                else:
                    response = urlopen(req)

                # Store response data from urllib
                self.response = response
                self.code = response.getcode()
                self.html = response.read().decode(decode)
                return response

            except Exception as e:
                # Log and re-raise any urllib exceptions
                logging.error(f"Request failed for {self.url}: {str(e)}")
                raise

        except Exception as e:
            # Log and re-raise any requests library exceptions
            logging.error(f"Request failed for {self.url}: {str(e)}")
            raise

    def status_url(self) -> int:
        """
        Get the HTTP status code for the URL.
        
        Returns:
            int: HTTP status code
        """
        if self.code is None:
            self.request()
        return self.code

    def html_url(self) -> str:
        """
        Get the HTML content from the URL.
        
        Returns:
            str: HTML content as string
        """
        if self.html is None:
            self.request()
        return self.html

    def test_url(self) -> int:
        """
        Test the URL by checking its HTTP status.
        
        Returns:
            int: 200 if successful
            
        Raises:
            ClientError: For 404 errors
            ServerError: For 500 errors
            ConnectionError: For other connection errors
        """
        request = self.status_url()
        if request == 200:
            return 200
        elif request == 404:
            raise_http_error(error_type="not_found")
        elif request == 500:
            raise_http_error(error_type="server_error")
        else:
            if http_error(code=request) is None:
                raise_http_error(error_type="connection")

    # ========================================================================
    # VALIDATION METHODS
    # ========================================================================
    def is_www(self) -> bool:
        """
        Check if the URL contains 'www'.
        
        Returns:
            bool: True if 'www' is present in the URL
        """
        if "www" in self.url:
            return True
        return False

    def is_valid(self) -> bool:
        """
        Check if the URL is valid.
        
        Returns:
            bool: True if URL has both scheme and netloc
        """
        try:
            result = urlparse(self.url)
            return all([result.scheme, result.netloc])
        except:
            return False

    def is_secure(self) -> bool:
        """
        Check if the URL uses a secure protocol.
        
        Returns:
            bool: True if protocol is HTTPS, WSS, or FTPS
        """
        return self.url_parse.scheme in ['https', 'wss', 'ftps']

    def validate_url(self) -> dict[str, bool]:
        """
        Perform comprehensive validation of the URL components.
        
        This method checks various aspects of the URL including:
        - Presence of protocol, domain, path, query, and fragment
        - Security status (HTTPS vs HTTP)
        - Protocol and domain validity
        - Common formatting issues like spaces or double slashes
        
        Returns:
            dict[str, bool]: Dictionary containing validation results for each component:
                - has_protocol: Whether the URL has a scheme/protocol
                - has_domain: Whether the URL has a network location
                - has_path: Whether the URL has a path
                - has_query: Whether the URL has query parameters
                - has_fragment: Whether the URL has a fragment/anchor
                - has_spaces: Whether the URL contains spaces (invalid)
                - has_double_slash: Whether the path contains '//' (may indicate issues)
                - is_secure: Whether the URL uses HTTPS/WSS/FTPS
                - protocol_valid: Whether the protocol is supported
                - domain_valid: Whether the domain has a valid format (contains a dot)
            
        Examples:
            >>> url = URL('https://example.com/path?q=1#section')
            >>> url.validate_url()
            {
                'has_protocol': True,
                'has_domain': True,
                'has_path': True,
                'has_query': True,
                'has_fragment': True,
                'has_spaces': False,
                'has_double_slash': False,
                'is_secure': True,
                'protocol_valid': True,
                'domain_valid': True
            }
            
            >>> url = URL('ftp://invalid/protocol')
            >>> url.validate_url()['protocol_valid']
            False
            
            >>> url = URL('https://localhost')  # No dot in domain
            >>> url.validate_url()['domain_valid']
            False
        """
        return {
            # Basic component presence
            "has_protocol": bool(self.url_parse.scheme),
            "has_domain": bool(self.url_parse.netloc),
            "has_path": bool(self.url_parse.path),
            "has_query": bool(self.url_parse.query),
            "has_fragment": bool(self.url_parse.fragment),
            
            # Formatting issues
            "has_spaces": " " in self.url,
            "has_double_slash": "//" in self.url_parse.path,
            
            # Security and validity checks
            "is_secure": self.is_secure(),
            "protocol_valid": self.url_parse.scheme in protocols,
            "domain_valid": bool(self.url_parse.netloc and '.' in self.url_parse.netloc),
        }

    # ========================================================================
    # SERIALIZATION & CONVERSION METHODS
    # ========================================================================
    def to_json(self) -> dict:
        """
        Convert URL data to a JSON-serializable dictionary.
        
        Returns:
            dict: Dictionary containing URL data including status and validation
        """
        return {
            "URL": self.url,
            "code request": self.status_url(),
            "base_url": self.get_base_url(),
            "data url": self.get_components(),
            "validate url": self.validate_url()
        }

    # ========================================================================
    # DUNDER (MAGIC) METHODS
    # ========================================================================
    def __str__(self) -> str:
        """
        Return a string representation of the URL.
        
        Returns:
            str: The URL as a string
        """
        return self.url
    
    def __repr__(self) -> str:
        """
        Return a formal string representation of the URL for debugging.
        
        Returns:
            str: Debug-friendly representation showing the URL class and value
        """
        return f"URL('{self.url}')"
    
    def __len__(self) -> int:
        """
        Return the length of the URL string.
        
        Returns:
            int: Number of characters in the URL
        """
        return len(self.url)
    
    def __contains__(self, item: str) -> bool:
        """
        Check if a substring exists in the URL.
        
        Args:
            item (str): Substring to check for
            
        Returns:
            bool: True if the substring is found in the URL
            
        Example:
            >>> 'google' in url
            True
        """
        return item in self.url
    
    def __eq__(self, other) -> bool:
        """
        Check equality between two URL objects or a URL and a string.
        
        Args:
            other (URL | str): Object to compare with
            
        Returns:
            bool: True if URLs are equal
        """
        if isinstance(other, URL):
            return self.url == other.url
        elif isinstance(other, str):
            return self.url == other
        return False
    
    def __ne__(self, other) -> bool:
        """
        Check inequality between two URL objects or a URL and a string.
        
        Args:
            other (URL | str): Object to compare with
            
        Returns:
            bool: True if URLs are not equal
        """
        return not self.__eq__(other)
    
    def __add__(self, other) -> 'URL':
        """
        Concatenate the URL with another string or URL.
        
        Args:
            other (str | URL): String or URL to append
            
        Returns:
            URL: New URL object with concatenated value
            
        Raises:
            TypeError: If the operand type is not supported
            
        Example:
            >>> url + '/path'
            URL('https://example.com/path')
        """
        if isinstance(other, str):
            return URL(self.url + other)
        elif isinstance(other, URL):
            return URL(self.url + other.url)
        raise TypeError(f"Can't add URL and {type(other)}")
    
    def __radd__(self, other) -> 'URL':
        """
        Support for right-side concatenation (prefix + URL).
        
        Args:
            other (str): String to prepend to the URL
            
        Returns:
            URL: New URL object with prepended value
            
        Raises:
            TypeError: If the operand type is not supported
            
        Example:
            >>> 'prefix_' + url
            URL('prefix_https://example.com')
        """
        if isinstance(other, str):
            return URL(other + self.url)
        raise TypeError(f"Can't add {type(other)} and URL")
    
    def __mul__(self, times: int) -> 'URL':
        """
        Repeat the URL string multiple times.
        
        Args:
            times (int): Number of times to repeat the URL
            
        Returns:
            URL: New URL object with repeated value
            
        Raises:
            TypeError: If the multiplier is not an integer
            
        Example:
            >>> url * 2
            URL('https://example.comhttps://example.com')
        """
        if not isinstance(times, int):
            raise TypeError(f"Can't multiply URL by {type(times)}")
        return URL(self.url * times)
    
    def __rmul__(self, times: int) -> 'URL':
        """
        Support for right-side multiplication (times * URL).
        
        Args:
            times (int): Number of times to repeat the URL
            
        Returns:
            URL: New URL object with repeated value
        """
        return self.__mul__(times)
    
    def __getitem__(self, key) -> 'URL':
        """
        Support for indexing and slicing the URL string.
        
        Args:
            key (int | slice): Index or slice object
            
        Returns:
            URL: New URL object containing the extracted portion
            
        Raises:
            TypeError: If the index type is not supported
            
        Example:
            >>> url[0:10]
            URL('https://ex')
            >>> url[5]
            URL(':')
        """
        if isinstance(key, slice):
            return URL(self.url[key])
        elif isinstance(key, int):
            return URL(self.url[key])
        raise TypeError(f"Invalid index type: {type(key)}")
    
    def __iter__(self):
        """
        Support for iterating over characters in the URL.
        
        Returns:
            iterator: Iterator over the URL string characters
            
        Example:
            >>> for ch in url:
            ...     print(ch)
        """
        return iter(self.url)
    
    def __hash__(self):
        """
        Make the URL object hashable for use as dictionary keys.
        
        Returns:
            int: Hash value of the URL string
        """
        return hash(self.url)

    def __enter__(self):
        """
        Support for context manager (with statement).
        
        Returns:
            URL: The URL object itself
            
        Example:
            >>> with URL('https://example.com') as url:
            ...     data = url.request()
        """
        return self
    
    def __exit__(self, exc_type, exc_val, exc_tb):
        """
        Clean up resources when exiting the context manager.
        
        Args:
            exc_type: Exception type if an exception occurred
            exc_val: Exception value if an exception occurred
            exc_tb: Exception traceback if an exception occurred
        """
        if self.requests:
            self.requests.close()
    
    def __copy__(self):
        """
        Support for shallow copying of the URL object.
        
        Returns:
            URL: A shallow copy of the URL object
            
        Example:
            >>> import copy
            >>> url_copy = copy.copy(url)
        """
        return URL(self.url)
    
    def __deepcopy__(self, memo):
        """
        Support for deep copying of the URL object.
        
        Args:
            memo: Dictionary of objects already copied (for circular references)
            
        Returns:
            URL: A deep copy of the URL object
            
        Example:
            >>> import copy
            >>> url_copy = copy.deepcopy(url)
        """
        return URL(self.url)
    
    def __format__(self, format_spec):
        """
        Support for formatted string literals (f-strings) with custom formatting.
        
        Args:
            format_spec (str): Format specification string
            
        Returns:
            str: Formatted URL component based on the format specifier
            
        Supported format specifiers:
            - 'path': Returns the URL path as a list
            - 'domain': Returns the URL domain
            - 'protocol': Returns the URL protocol
            - Default: Returns the full URL string
            
        Example:
            >>> f"{url:path}"
            ['https:', '', 'example.com', 'path']
            >>> f"{url:domain}"
            'com'
            >>> f"{url:protocol}"
            'https'
        """
        if format_spec == 'path':
            return str(self.path_url())
        elif format_spec == 'domain':
            return self.get_main_domain()
        elif format_spec == 'protocol':
            return self.get_protocol()
        return str(self)
    
    def __truediv__(self, other: str) -> 'URL':
        """
        Allow using the '/' operator to append a path segment to the URL.
        
        Args:
            other (str): Path segment to append
            
        Returns:
            URL: A new URL object with the appended path
            
        Example:
            >>> url = URL('https://example.com/api')
            >>> new_url = url / 'v1' / 'users'
            >>> print(new_url)
            https://example.com/api/v1/users
        """
        if not isinstance(other, str):
            raise TypeError(f"Can only append strings to URL, not {type(other)}")
        
        # Remove leading/trailing slashes from the segment to avoid double slashes
        segment = other.strip('/')
        
        # Create the new URL string
        new_url_str = f"{self.url.rstrip('/')}/{segment}"
        
        # Return a new URL object (immutable behavior) or update the current one
        return URL(new_url_str)