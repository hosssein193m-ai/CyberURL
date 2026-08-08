"""
HTTP Request Handler Module

This module provides a robust HTTP request handling class with advanced features
including automatic retries, rate limit detection, link validation, and session management.
"""

from .URL import URL
from .errors import *
from .Cookie import Cookie
import logging
import datetime
import json
import base64
from typing import Union, Dict, Optional, List, Generator, Any
try:
    import requests
    status_requests = True    
except ImportError:
    import urllib.request
    import urllib.parse
    status_requests = False


logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

class Request:
    """
    Advanced HTTP request handler with retry logic and session management.
    
    This class provides methods for making HTTP requests with automatic retries,
    exponential backoff, rate limit detection, and link validation.
    
    Attributes:
        url (URL): The URL object to make requests to
        session (requests.Session): Persistent session for connection pooling
        response: Last response object
        error: Last error encountered
        status_code: Last HTTP status code
        response_time: Time taken for last request
        request_time: Timestamp of last request
        _response_data: Parsed response data
        _response_headers: Last response headers
        _response_url: Final URL after redirects
        _rate_limit_info: Cached rate limit information
        _retry_count: Number of retries performed
        
    Examples:
        >>> from URL import URL
        >>> url_obj = URL("https://api.example.com")
        >>> handler = Request(url_obj)
        >>> response = handler.fetch_url()
        >>> print(response.status_code)
    """
    
    def __init__(self, url: URL, max_retries: int = 3, backoff_factor: float = 0.5):
        """
        Initialize the request handler with a URL object.
        
        Args:
            url (URL): URL object containing the target URL
            max_retries (int): Maximum number of retries for failed requests
            backoff_factor (float): Exponential backoff factor for retries
            
        Raises:
            TypeError: If url is not a URL object
            ValueError: If the URL is empty or invalid
        """
        if not isinstance(url, URL):
            raise TypeError("url must be a URL object")
        
        if not url or url.strip() == '':
            raise ValueError("URL cannot be empty")
        
        self.url = url
        self.max_retries = max_retries
        self.backoff_factor = backoff_factor
        self.session = None
        
        # Initialize response attributes
        self._initialize_response_attributes()
        
        # Rate limit tracking
        self._rate_limit_info = {}
        self._retry_count = 0
        
        # Create session if requests is available
        if status_requests:
            self.session = requests.Session()
            # Set default headers
            self.session.headers.update({
                'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 '
                             '(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36'
            })
        
    def __enter__(self):
        """Context manager entry - returns self for use in with statements."""
        return self
        
    def __exit__(self, exc_type, exc_val, exc_tb):
        """Context manager exit - ensures proper cleanup of session."""
        self.close()
        
    def close(self):
        """Close the persistent session and release resources."""
        if self.session:
            self.session.close()
            logger.debug("Session closed successfully")

    def _initialize_response_attributes(self):
        """
        Initialize all response-related attributes to their default values.
        This method should be called at the start of each request operation.
        """
        self.response = None
        self.error = None
        self.status_code = None
        self.response_time = None
        self.request_time = datetime.datetime.now()
        self._response_data = None
        self._response_headers = {}
        self._response_url = None
        self._rate_limit_info = {}
        self._retry_count = 0
        logger.debug("Response attributes initialized to default values")

    def _update_response_attributes(self, response=None, error=None, status_code=None):
        """
        Update response attributes after request completion.
        
        Args:
            response: Response object from requests/urllib
            error: Exception object if an error occurred
            status_code: HTTP status code
        """
        end_time = datetime.datetime.now()
        self.response_time = (end_time - self.request_time).total_seconds()
        
        if response:
            self.response = response
            self.status_code = getattr(response, 'status_code', getattr(response, 'status', None))
            self._response_headers = dict(getattr(response, 'headers', {}))
            self._response_url = getattr(response, 'url', str(self.url))
            
            # Extract response data
            try:
                if hasattr(response, 'json'):
                    content_type = response.headers.get('Content-Type', '')
                    if 'application/json' in content_type:
                        self._response_data = response.json()
                    elif 'text/' in content_type:
                        self._response_data = response.text
                    else:
                        self._response_data = response.content
                elif hasattr(response, 'read'):
                    # urllib response
                    raw_data = response.read()
                    # Try to decode as text if possible
                    try:
                        self._response_data = raw_data.decode('utf-8')
                    except UnicodeDecodeError:
                        self._response_data = raw_data
                else:
                    self._response_data = getattr(response, 'content', None)
            except Exception as e:
                logger.warning(f"Error extracting response data: {e}")
                self._response_data = getattr(response, 'content', None)
            
            # Extract rate limit information from headers
            self._extract_rate_limit_info(self._response_headers)
        
        if error:
            self.error = error
            if not self.status_code:
                self.status_code = getattr(error, 'code', None)
        
        if status_code:
            self.status_code = status_code
        
        # Log final status
        status_msg = "Request completed - "
        if self.status_code:
            status_msg += f"Status: {self.status_code}, "
        status_msg += f"Time: {self.response_time:.2f}s, "
        if self.error:
            status_msg += f"Error: {type(self.error).__name__}"
        else:
            status_msg += "Success"
        
        logger.debug(status_msg)

    def _extract_rate_limit_info(self, headers: Dict) -> None:
        """
        Extract rate limit information from response headers.
        
        Args:
            headers (Dict): Response headers
        """
        rate_limit_headers = {
            'retry-after': 'retry_after',
            'x-ratelimit-remaining': 'remaining',
            'x-ratelimit-limit': 'limit',
            'x-ratelimit-reset': 'reset',
            'x-ratelimit-used': 'used'
        }
        
        for header_key, data_key in rate_limit_headers.items():
            value = headers.get(header_key)
            if value is not None:
                try:
                    # Try to convert to int if possible
                    if value.isdigit():
                        self._rate_limit_info[data_key] = int(value)
                    else:
                        self._rate_limit_info[data_key] = value
                except (AttributeError, ValueError):
                    self._rate_limit_info[data_key] = value
        
        # Calculate requests made if both limit and remaining are available
        if 'limit' in self._rate_limit_info and 'remaining' in self._rate_limit_info:
            try:
                self._rate_limit_info['requests_made'] = (
                    int(self._rate_limit_info['limit']) - int(self._rate_limit_info['remaining'])
                )
            except (ValueError, TypeError):
                self._rate_limit_info['requests_made'] = None

    def _should_retry(self, error: Exception) -> bool:
        """
        Determine if a request should be retried based on the error.
        
        Args:
            error (Exception): The error that occurred
            
        Returns:
            bool: True if should retry, False otherwise
        """
        if self._retry_count >= self.max_retries:
            return False
        
        # Retry on these types of errors
        retryable_errors = (
            ConnectionError,
            TimeoutError,
            requests.exceptions.ConnectionError if status_requests else None,
            requests.exceptions.Timeout if status_requests else None,
            requests.exceptions.SSLError if status_requests else None,
        )
        
        # Filter out None values
        retryable_errors = tuple(e for e in retryable_errors if e is not None)
        
        if isinstance(error, retryable_errors):
            return True
        
        # Retry on 5xx server errors
        if hasattr(error, 'code'):
            code = getattr(error, 'code', None)
            if code and 500 <= code < 600:
                return True
        
        # Retry on rate limiting (429)
        if hasattr(error, 'code') and getattr(error, 'code', None) == 429:
            return True
        
        return False

    def _calculate_backoff(self) -> float:
        """
        Calculate backoff time for retries using exponential backoff.
        
        Returns:
            float: Backoff time in seconds
        """
        return self.backoff_factor * (2 ** (self._retry_count - 1))

    def fetch_url(self, 
                  use_custom_headers: bool = False, 
                  headers: Optional[Dict] = None,
                  timeout: int = 30,
                  allow_redirects: bool = True,
                  stream: bool = False) -> Union[requests.Response, Any]:
        """
        Perform an HTTP GET request with automatic retry logic.
        
        Args:
            use_custom_headers (bool): Whether to use custom headers. Defaults to False.
            headers (Optional[Dict]): Custom HTTP headers. Defaults to Chrome User-Agent.
            timeout (int): Request timeout in seconds. Defaults to 30.
            allow_redirects (bool): Whether to follow redirects. Defaults to True.
            stream (bool): Whether to stream the response. Defaults to False.
        
        Returns:
            Union[requests.Response, Any]: The response object on successful request.
        
        Raises:
            TimeoutError: If the request times out.
            ConnectionError: If connection to server fails.
            ClientError: For HTTP 4xx client errors.
            ServerError: For HTTP 5xx server errors.
            RedirectError: For redirect-related issues.
            RequestError: For general request failures.
            URLError: For URL-related issues.
            SSLError: For SSL/TLS certificate issues.
            
        Examples:
            >>> handler = Request(URL("https://api.example.com/data"))
            >>> response = handler.fetch_url()
            >>> print(response.status_code)
            200
        """
        # Initialize response attributes
        self._initialize_response_attributes()
        self._retry_count = 0
        
        url_str = str(self.url)
        url_str = self._fix_url(url_str)
        
        default_headers = {
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 '
                         '(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36'
        }
        
        if use_custom_headers and headers:
            request_headers = headers
        else:
            request_headers = default_headers
        
        last_error = None
        
        while self._retry_count <= self.max_retries:
            try:
                if status_requests:
                    response = requests.get(
                        url_str, 
                        headers=request_headers,
                        timeout=timeout,
                        allow_redirects=allow_redirects,
                        stream=stream
                    )
                    
                    # Handle error status codes
                    if response.status_code >= 400:
                        if response.status_code < 500:
                            error = ClientError(
                                code=response.status_code,
                                message=f"Client error for URL {url_str}",
                                response=response
                            )
                            self._update_response_attributes(error=error, response=response)
                            
                            # Don't retry on client errors (4xx)
                            if 400 <= response.status_code < 500:
                                raise error
                        else:
                            error = ServerError(
                                code=response.status_code,
                                message=f"Server error for URL {url_str}",
                                response=response
                            )
                            self._update_response_attributes(error=error, response=response)
                            
                            # Retry on server errors (5xx)
                            if self._should_retry(error):
                                self._retry_count += 1
                                backoff_time = self._calculate_backoff()
                                logger.warning(f"Server error, retrying in {backoff_time:.2f}s (attempt {self._retry_count}/{self.max_retries})")
                                import time
                                time.sleep(backoff_time)
                                continue
                            else:
                                raise error
                    
                    # Handle redirects
                    if 300 <= response.status_code < 400 and not allow_redirects:
                        error = RedirectError(
                            code=response.status_code,
                            message=f"Redirect required for URL {url_str}",
                            response=response
                        )
                        self._update_response_attributes(error=error, response=response)
                        raise error
                    
                    # Success
                    self._update_response_attributes(response=response)
                    logger.debug(f"Successfully fetched URL: {url_str}")
                    return response
                    
                else:
                    # Using urllib
                    req = urllib.request.Request(url_str, headers=request_headers)
                    response = urllib.request.urlopen(req, timeout=timeout)
                    
                    # Success
                    self._update_response_attributes(response=response)
                    logger.debug(f"Successfully fetched URL: {url_str}")
                    return response
                    
            except requests.exceptions.Timeout as e:
                logger.warning(f"Timeout fetching URL {url_str}: {e}")
                error = TimeoutError(
                    message=f"Request timed out after {timeout}s",
                    url=url_str,
                    timeout=timeout,
                    error="CONNECT_TIMEOUT"
                )
                self._update_response_attributes(error=error)
                last_error = error
                
                if self._should_retry(error):
                    self._retry_count += 1
                    backoff_time = self._calculate_backoff()
                    logger.warning(f"Timeout, retrying in {backoff_time:.2f}s (attempt {self._retry_count}/{self.max_retries})")
                    import time
                    time.sleep(backoff_time)
                    continue
                else:
                    raise error
                    
            except requests.exceptions.ConnectionError as e:
                logger.warning(f"Connection error for URL {url_str}: {e}")
                error = ConnectionError(
                    message=f"Failed to connect to server",
                    url=url_str,
                    error="CONNECTION_REFUSED"
                )
                self._update_response_attributes(error=error)
                last_error = error
                
                if self._should_retry(error):
                    self._retry_count += 1
                    backoff_time = self._calculate_backoff()
                    logger.warning(f"Connection error, retrying in {backoff_time:.2f}s (attempt {self._retry_count}/{self.max_retries})")
                    import time
                    time.sleep(backoff_time)
                    continue
                else:
                    raise error
                    
            except requests.exceptions.SSLError as e:
                logger.error(f"SSL error for URL {url_str}: {e}")
                error = SSLError(
                    message=f"SSL certificate verification failed",
                    error="CERT_INVALID"
                )
                self._update_response_attributes(error=error)
                last_error = error
                
                # Don't retry on SSL errors
                raise error
                
            except requests.exceptions.TooManyRedirects as e:
                logger.error(f"Too many redirects for URL {url_str}: {e}")
                error = RequestError(
                    message=f"Too many redirects",
                    url=url_str,
                    method="GET",
                    error="TOO_MANY_REDIRECTS"
                )
                self._update_response_attributes(error=error)
                last_error = error
                raise error
                
            except requests.exceptions.InvalidURL as e:
                logger.error(f"Invalid URL {url_str}: {e}")
                error = URLError(
                    message=f"Invalid URL format",
                    url=url_str,
                    error="INVALID_URL"
                )
                self._update_response_attributes(error=error)
                last_error = error
                raise error
                
            except (ClientError, ServerError, RedirectError, TimeoutError, 
                    ConnectionError, SSLError, RequestError, URLError, HTTPError):
                # These errors are already handled and attributes updated
                raise
                
            except Exception as e:
                logger.error(f"Failed to fetch URL {url_str}: {e}")
                error = RequestError(
                    message=f"Request failed for {url_str}",
                    url=url_str,
                    method="GET",
                    error="UNKNOWN"
                )
                self._update_response_attributes(error=error)
                last_error = error
                
                if self._should_retry(error):
                    self._retry_count += 1
                    backoff_time = self._calculate_backoff()
                    logger.warning(f"Unexpected error, retrying in {backoff_time:.2f}s (attempt {self._retry_count}/{self.max_retries})")
                    import time
                    time.sleep(backoff_time)
                    continue
                else:
                    raise error
        
        # If we've exhausted all retries
        if last_error:
            raise last_error
        else:
            raise RequestError(
                message=f"Failed to fetch URL after {self.max_retries} retries",
                url=url_str,
                method="GET",
                error="MAX_RETRIES_EXCEEDED"
            )

    def execute_request(self, 
                        method: str = "GET", 
                        headers: Optional[Dict] = None, 
                        proxies: Optional[Dict] = None, 
                        auth: Optional[tuple] = None, 
                        data: Optional[Dict] = None,
                        json_data: Optional[Dict] = None,
                        timeout: int = 30,
                        stream: bool = False,
                        allow_redirects: bool = True) -> Union[requests.Response, Any]:
        """
        Execute an HTTP request with customizable configurations.
        
        Args:
            method (str): HTTP method (GET, POST, PUT, DELETE, etc.). Defaults to "GET".
            headers (Optional[Dict]): Custom HTTP headers.
            proxies (Optional[Dict]): Proxy configuration.
            auth (Optional[tuple]): Basic authentication (username, password).
            data (Optional[Dict]): Form data payload.
            json_data (Optional[Dict]): JSON data payload.
            timeout (int): Request timeout in seconds. Defaults to 30.
            stream (bool): Whether to stream the response. Defaults to False.
            allow_redirects (bool): Whether to follow redirects. Defaults to True.
        
        Returns:
            Union[requests.Response, Any]: The response object on successful request.
        
        Raises:
            TimeoutError: If the request times out.
            ConnectionError: If connection to server fails.
            ClientError: For HTTP 4xx client errors.
            ServerError: For HTTP 5xx server errors.
            RedirectError: For redirect-related issues.
            RequestError: For general request failures.
            URLError: For URL-related issues.
            SSLError: For SSL/TLS certificate issues.
            ValueError: If the HTTP method is unsupported.
            
        Examples:
            >>> handler = Request(URL("https://httpbin.org/post"))
            >>> response = handler.execute_request(method="POST", json_data={"key": "value"})
            >>> print(response.status_code)
            200
        """
        # Initialize response attributes
        self._initialize_response_attributes()
        self._retry_count = 0
        
        url_str = str(self.url)
        url_str = self._fix_url(url_str)
        
        valid_methods = ['GET', 'POST', 'PUT', 'DELETE', 'PATCH', 'HEAD', 'OPTIONS']
        method = method.upper()
        
        if method not in valid_methods:
            error = RequestError(
                message=f"Unsupported HTTP method: {method}",
                url=url_str,
                method=method,
                error="INVALID_METHOD"
            )
            self._update_response_attributes(error=error)
            raise error
        
        last_error = None
        
        while self._retry_count <= self.max_retries:
            try:
                if status_requests:
                    # Create a new session if none exists
                    if not self.session:
                        self.session = requests.Session()
                    
                    if headers:
                        session_headers = self.session.headers.copy()
                        session_headers.update(headers)
                        self.session.headers = session_headers
                    
                    if proxies:
                        self.session.proxies = proxies
                    
                    if auth:
                        self.session.auth = auth
                    
                    # Handle rate limiting by checking if we have rate limit info
                    if self._rate_limit_info.get('remaining') is not None:
                        remaining = self._rate_limit_info['remaining']
                        if isinstance(remaining, (int, float)) and remaining <= 0:
                            logger.warning("Rate limit exhausted, waiting before making request")
                            import time
                            time.sleep(5)  # Wait before making the request
                    
                    response = self.session.request(
                        method=method,
                        url=url_str,
                        data=data,
                        json=json_data,
                        timeout=timeout,
                        stream=stream,
                        allow_redirects=allow_redirects
                    )
                    
                    # Handle error status codes
                    if response.status_code >= 400:
                        if response.status_code < 500:
                            error = ClientError(
                                code=response.status_code,
                                message=f"Client error for {method} request to {url_str}",
                                response=response
                            )
                            self._update_response_attributes(error=error, response=response)
                            
                            # Don't retry on client errors (4xx)
                            if 400 <= response.status_code < 500:
                                raise error
                        else:
                            error = ServerError(
                                code=response.status_code,
                                message=f"Server error for {method} request to {url_str}",
                                response=response
                            )
                            self._update_response_attributes(error=error, response=response)
                            
                            # Retry on server errors (5xx)
                            if self._should_retry(error):
                                self._retry_count += 1
                                backoff_time = self._calculate_backoff()
                                logger.warning(f"Server error, retrying in {backoff_time:.2f}s (attempt {self._retry_count}/{self.max_retries})")
                                import time
                                time.sleep(backoff_time)
                                continue
                            else:
                                raise error
                    
                    # Success
                    self._update_response_attributes(response=response)
                    logger.debug(f"Successfully executed {method} request to {url_str}")
                    return response
                    
                else:
                    # Using urllib
                    request_data = None
                    if json_data:
                        request_data = json.dumps(json_data).encode('utf-8')
                        if not headers:
                            headers = {}
                        headers['Content-Type'] = 'application/json'
                    elif data:
                        request_data = urllib.parse.urlencode(data).encode('utf-8')
                        if not headers:
                            headers = {}
                        headers['Content-Type'] = 'application/x-www-form-urlencoded'
                    
                    if auth:
                        credentials = base64.b64encode(f"{auth[0]}:{auth[1]}".encode('utf-8')).decode('utf-8')
                        if not headers:
                            headers = {}
                        headers['Authorization'] = f'Basic {credentials}'
                    
                    req = urllib.request.Request(
                        url=url_str,
                        data=request_data,
                        headers=headers or {},
                        method=method
                    )
                    
                    if proxies:
                        proxy_handler = urllib.request.ProxyHandler(proxies)
                        opener = urllib.request.build_opener(proxy_handler)
                        response = opener.open(req, timeout=timeout)
                    else:
                        response = urllib.request.urlopen(req, timeout=timeout)
                    
                    # Success
                    self._update_response_attributes(response=response)
                    logger.debug(f"Successfully executed {method} request to {url_str}")
                    return response
                    
            except requests.exceptions.Timeout as e:
                logger.warning(f"Timeout executing {method} request to {url_str}: {e}")
                error = TimeoutError(
                    message=f"Request timed out after {timeout}s",
                    url=url_str,
                    timeout=timeout,
                    error="CONNECT_TIMEOUT"
                )
                self._update_response_attributes(error=error)
                last_error = error
                
                if self._should_retry(error):
                    self._retry_count += 1
                    backoff_time = self._calculate_backoff()
                    logger.warning(f"Timeout, retrying in {backoff_time:.2f}s (attempt {self._retry_count}/{self.max_retries})")
                    import time
                    time.sleep(backoff_time)
                    continue
                else:
                    raise error
                    
            except requests.exceptions.ConnectionError as e:
                logger.warning(f"Connection error for {method} request to {url_str}: {e}")
                error = ConnectionError(
                    message=f"Failed to connect to server",
                    url=url_str,
                    error="CONNECTION_REFUSED"
                )
                self._update_response_attributes(error=error)
                last_error = error
                
                if self._should_retry(error):
                    self._retry_count += 1
                    backoff_time = self._calculate_backoff()
                    logger.warning(f"Connection error, retrying in {backoff_time:.2f}s (attempt {self._retry_count}/{self.max_retries})")
                    import time
                    time.sleep(backoff_time)
                    continue
                else:
                    raise error
                    
            except requests.exceptions.SSLError as e:
                logger.error(f"SSL error for {method} request to {url_str}: {e}")
                error = SSLError(
                    message=f"SSL certificate verification failed",
                    error="CERT_INVALID"
                )
                self._update_response_attributes(error=error)
                last_error = error
                raise error
                
            except requests.exceptions.TooManyRedirects as e:
                logger.error(f"Too many redirects for {method} request to {url_str}: {e}")
                error = RequestError(
                    message=f"Too many redirects",
                    url=url_str,
                    method=method,
                    error="TOO_MANY_REDIRECTS"
                )
                self._update_response_attributes(error=error)
                last_error = error
                raise error
                
            except requests.exceptions.InvalidURL as e:
                logger.error(f"Invalid URL for {method} request: {url_str}")
                error = URLError(
                    message=f"Invalid URL format",
                    url=url_str,
                    error="INVALID_URL"
                )
                self._update_response_attributes(error=error)
                last_error = error
                raise error
                
            except (ClientError, ServerError, RedirectError, TimeoutError, 
                    ConnectionError, SSLError, RequestError, URLError, HTTPError):
                raise
                
            except Exception as e:
                logger.error(f"Failed to execute {method} request to {url_str}: {e}")
                error = RequestError(
                    message=f"Request failed for {url_str}",
                    url=url_str,
                    method=method,
                    error="UNKNOWN"
                )
                self._update_response_attributes(error=error)
                last_error = error
                
                if self._should_retry(error):
                    self._retry_count += 1
                    backoff_time = self._calculate_backoff()
                    logger.warning(f"Unexpected error, retrying in {backoff_time:.2f}s (attempt {self._retry_count}/{self.max_retries})")
                    import time
                    time.sleep(backoff_time)
                    continue
                else:
                    raise error
        
        # If we've exhausted all retries
        if last_error:
            raise last_error
        else:
            raise RequestError(
                message=f"Failed to execute {method} request after {self.max_retries} retries",
                url=url_str,
                method=method,
                error="MAX_RETRIES_EXCEEDED"
            )

    def get_rate_limit_info(self) -> Dict[str, Union[int, str, None]]:
        """
        Extract rate limit information from the last response headers.
        
        Returns:
            Dict[str, Union[int, str, None]]: Rate limit information dictionary
            
        Examples:
            >>> handler = Request(URL("https://api.github.com/users/octocat"))
            >>> handler.fetch_url()
            >>> rate_info = handler.get_rate_limit_info()
            >>> print(f"Requests remaining: {rate_info['remaining']}")
        """
        if not self._rate_limit_info:
            # If we have a response, try to extract from it
            if self.response:
                headers = getattr(self.response, 'headers', {})
                if not headers and self._response_headers:
                    headers = self._response_headers
                self._extract_rate_limit_info(headers)
        
        return self._rate_limit_info.copy()

    def session_manager(self, 
                       headers: Optional[Dict] = None, 
                       cookies: Cookie = None) -> Generator[requests.Session, None, None]:
        """
        Context manager for requests Session with custom headers and cookies.
        
        Args:
            headers (Optional[Dict]): HTTP headers for all requests.
            cookies (Optional[Dict]): Cookies to persist across requests.
        
        Yields:
            requests.Session: Configured Session object.
            
        Examples:
            >>> handler = Request(URL("https://api.example.com"))
            >>> with handler.session_manager(headers={'User-Agent': 'MyBot/1.0'}) as session:
            ...     response = session.get('https://api.example.com/data')
            ...     print(response.json())
        """
        if not status_requests:
            raise RuntimeError("requests library is not available")
        
        # Initialize response attributes
        self._initialize_response_attributes()
        
        session = None
        
        try:
            session = requests.Session()
            
            if headers:
                session.headers.update(headers)
            
            if cookies:
                if isinstance(cookies, Cookie):
                    cookies = Cookie(cookies)
                cookies.set_cookies(session)
            
            logger.debug(f"Session created with headers: {list(session.headers.keys())}")
            
            yield session
            
            logger.debug("Session completed successfully")
            
        except Exception as e:
            self._update_response_attributes(error=e)
            raise
            
        finally:
            if session:
                try:
                    session.close()
                    logger.debug("Session closed successfully")
                except Exception as e:
                    logger.warning(f"Error closing session: {e}")

    @staticmethod
    def _fix_url(url: URL) -> str:
        """
        Fix and normalize a URL string.
        
        Args:
            url (URL): The URL to fix.
            
        Returns:
            str: The normalized URL.
        """
        return URL(url).normalize()
    
    @property
    def response_data(self):
        """Get the parsed response data."""
        return self._response_data
    
    @property
    def response_headers(self):
        """Get the last response headers."""
        return self._response_headers
    
    @property
    def response_url(self):
        """Get the final URL after redirects."""
        return self._response_url
    
    @property
    def retry_count(self):
        """Get the number of retries performed."""
        return self._retry_count
    
    def get_response_info(self) -> Dict:
        """
        Get complete information about the last request.
        
        Returns:
            Dict: Dictionary containing all response information
        """
        return {
            'url': self._response_url,
            'status_code': self.status_code,
            'response_time': self.response_time,
            'request_time': self.request_time,
            'headers': self._response_headers,
            'data': self._response_data,
            'error': str(self.error) if self.error else None,
            'success': self.error is None,
            'retry_count': self._retry_count,
            'rate_limit_info': self._rate_limit_info
        }
    
    def is_success(self) -> bool:
        """
        Check if the last request was successful.
        
        Returns:
            bool: True if no error occurred, False otherwise
        """
        return self.error is None and self.status_code is not None and 200 <= self.status_code < 300
    
    def is_client_error(self) -> bool:
        """
        Check if the last request resulted in a client error.
        
        Returns:
            bool: True if status code is 4xx
        """
        return self.status_code is not None and 400 <= self.status_code < 500
    
    def is_server_error(self) -> bool:
        """
        Check if the last request resulted in a server error.
        
        Returns:
            bool: True if status code is 5xx
        """
        return self.status_code is not None and 500 <= self.status_code < 600
    
    def is_redirect(self) -> bool:
        """
        Check if the last request resulted in a redirect.
        
        Returns:
            bool: True if status code is 3xx
        """
        return self.status_code is not None and 300 <= self.status_code < 400
    
    def is_rate_limited(self) -> bool:
        """
        Check if the last request was rate limited.
        
        Returns:
            bool: True if status code is 429 or rate limit headers indicate exhaustion
        """
        if self.status_code == 429:
            return True
        
        remaining = self._rate_limit_info.get('remaining')
        if remaining is not None:
            try:
                return int(remaining) <= 0
            except (ValueError, TypeError):
                return False
        
        return False
    
    def get_retry_after(self) -> Optional[int]:
        """
        Get the retry-after value from rate limit headers.
        
        Returns:
            Optional[int]: Seconds to wait before retrying, or None if not available
        """
        retry_after = self._rate_limit_info.get('retry_after')
        if retry_after is not None:
            try:
                return int(retry_after)
            except (ValueError, TypeError):
                return None
        return None
    
    def reset(self):
        """
        Reset all response attributes to initial state.
        Useful for reusing the same handler for multiple requests.
        """
        self._initialize_response_attributes()
        logger.debug("Request handler reset to initial state")
    
    def __str__(self) -> str:
        """
        String representation of the request handler.
        
        Returns:
            str: Formatted string with request information
        """
        info = f"Request Handler for: {self.url}"
        if self.status_code:
            info += f"\nLast Status: {self.status_code}"
        if self.response_time:
            info += f"\nResponse Time: {self.response_time:.2f}s"
        if self.error:
            info += f"\nLast Error: {type(self.error).__name__}"
        if self._retry_count > 0:
            info += f"\nRetries: {self._retry_count}"
        if self._rate_limit_info:
            remaining = self._rate_limit_info.get('remaining')
            if remaining is not None:
                info += f"\nRate Limit Remaining: {remaining}"
        return info
    
    def __repr__(self) -> str:
        """
        Detailed representation of the request handler.
        
        Returns:
            str: Detailed string representation
        """
        return (f"Request(url={self.url!r}, "
                f"status_code={self.status_code}, "
                f"error={type(self.error).__name__ if self.error else None}, "
                f"retries={self._retry_count})")