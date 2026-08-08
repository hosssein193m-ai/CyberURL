"""
Cookie Module
=============
This module provides a flexible Cookie class for handling HTTP cookies from 
various sources including URLs, responses, dictionaries, strings, and lists.
"""

from .URL import URL
from .request import Request
from .errors import (
    CookieError, ConnectionError, TimeoutError
)
from typing import Any, Optional, Dict, List, Union
import json
import os

try:
    import requests
    status_requests = True
except ImportError:
    import http.client
    status_requests = False


class Cookie:
    """
    A comprehensive HTTP cookie handler class.
    
    This class provides a unified interface for parsing, manipulating, and
    managing cookies from various sources including URLs, HTTP responses,
    dictionaries, strings, and lists. It supports both requests library
    and built-in urllib/http.client.
    
    Attributes:
        value (Dict[str, str]): The cookie data as a dictionary
        _cookies (Dict[str, str], optional): Cached cookie dictionary
        _max_cookie_size (int): Maximum allowed size per cookie in bytes
        _max_cookie_count (int): Maximum allowed number of cookies
    """
    
    # Class-level constants for cookie limits
    MAX_COOKIE_SIZE = 4096  # 4KB per cookie (RFC 6265 recommendation)
    MAX_COOKIE_COUNT = 50   # Maximum cookies per domain (RFC 6265 recommendation)
    
    def __init__(self, value: Any, validate: bool = False, url: str = None):
        """
        Initialize a Cookie instance from various input types.
        
        Args:
            value (Any): Input data that can be:
                - URL: Fetches cookies from the URL
                - Cookie: Copies from another Cookie instance
                - requests.Response: Extracts cookies from a Response
                - http.client.HTTPResponse: Extracts cookies from an HTTP response
                - dict: Uses as-is
                - str: Parses cookie string (e.g., "name=value; session=123")
                - list: List of tuples, dicts, or cookie strings
            validate (bool): If True, validate cookies after initialization
            url (str, optional): URL associated with these cookies for error reporting
            
        Raises:
            CookieError: If validation fails and validate=True
            TypeError: If the input type is not supported
            
        Examples:
            >>> # From URL
            >>> cookie = Cookie(URL('https://example.com'))
            
            >>> # From string with validation
            >>> cookie = Cookie('session=abc123; theme=dark', validate=True)
            
            >>> # From dictionary
            >>> cookie = Cookie({'session': 'abc123', 'theme': 'dark'})
            
            >>> # From response
            >>> response = requests.get('https://example.com')
            >>> cookie = Cookie(response)
        """
        self._url = url
        self.value = self._process_value(value)
        self._cookies = None  # Cache for cookie data
        
        # Validate if requested
        if validate:
            self.validate(max_size=self.MAX_COOKIE_SIZE, max_count=self.MAX_COOKIE_COUNT)
    
    def _process_value(self, value: Any) -> Dict[str, str]:
        """
        Process various input types and return a cookie dictionary.
        
        Args:
            value (Any): Input value to process
            
        Returns:
            Dict[str, str]: Processed cookie dictionary
            
        Raises:
            CookieError: If the input type is not supported
            TypeError: If the input type is not supported (backward compatibility)
        """
        try:
            if isinstance(value, URL):
                return self._from_url(value)
            elif isinstance(value, Cookie):
                return self._from_cookie(value)
            elif status_requests and isinstance(value, requests.Response):
                return self._from_requests_response(value)
            elif isinstance(value, http.client.HTTPResponse):
                return self._from_http_response(value)
            elif isinstance(value, dict):
                return self._from_dict(value)
            elif isinstance(value, str):
                return self._from_string(value)
            elif isinstance(value, list):
                return self._from_list(value)
            else:
                raise CookieError(
                    message=f"Unsupported type for Cookie: {type(value).__name__}. "
                            f"Supported types: URL, Cookie, Response, dict, str, list",
                    error="UNSUPPORTED_TYPE",
                    url=self._url
                )
        except CookieError:
            raise
        except Exception as e:
            raise CookieError(
                message=f"Failed to process cookie value: {str(e)}",
                error="INVALID_COOKIE",
                url=self._url
            )
    
    @property
    def cookies(self) -> Dict[str, str]:
        """
        Access cookies as a dictionary.
        
        Returns:
            Dict[str, str]: The cookie dictionary
            
        Raises:
            CookieError: If cookies are empty and accessed
        """
        if self._cookies is None:
            self._cookies = self.value
        return self._cookies
    
    # ==================== Processing Methods ====================
    
    def _from_url(self, url: URL) -> Dict[str, str]:
        """
        Extract cookies from a URL by making a request.
        
        Args:
            url (URL): URL object to fetch cookies from
            
        Returns:
            Dict[str, str]: Extracted cookies
            
        Raises:
            CookieError: If cookies cannot be fetched from the URL
        """
        try:
            response = Request(url).fetch_url()
            if status_requests and isinstance(response, requests.Response):
                cookies = dict(response.cookies)
            elif hasattr(response, 'cookies'):
                cookies = dict(response.cookies)
            else:
                cookies = self._extract_cookies_from_http_response(response)
            
            if not cookies:
                raise CookieError(
                    message=f"No cookies found in response from {url}",
                    error="COOKIE_NOT_FOUND",
                    url=str(url)
                )
            return cookies
            
        except CookieError:
            raise
        except ConnectionError as e:
            raise CookieError(
                message=f"Connection error while fetching cookies from {url}: {str(e)}",
                error="COOKIE_STORE_ERROR",
                url=str(url)
            )
        except TimeoutError as e:
            raise CookieError(
                message=f"Timeout while fetching cookies from {url}: {str(e)}",
                error="COOKIE_STORE_ERROR",
                url=str(url)
            )
        except Exception as e:
            raise CookieError(
                message=f"Error fetching cookies from URL {url}: {str(e)}",
                error="COOKIE_STORE_ERROR",
                url=str(url)
            )
    
    def _from_cookie(self, cookie: 'Cookie') -> Dict[str, str]:
        """
        Copy cookies from another Cookie instance.
        
        Args:
            cookie (Cookie): Cookie instance to copy from
            
        Returns:
            Dict[str, str]: Copied cookie dictionary
            
        Raises:
            CookieError: If the source cookie is empty
        """
        cookies = cookie.cookies.copy()
        if not cookies:
            raise CookieError(
                message="Cannot copy from an empty Cookie instance",
                error="COOKIE_EMPTY"
            )
        return cookies
    
    def _from_requests_response(self, response: requests.Response) -> Dict[str, str]:
        """
        Extract cookies from a requests Response object.
        
        Args:
            response (requests.Response): Response object
            
        Returns:
            Dict[str, str]: Extracted cookies
            
        Raises:
            CookieError: If no cookies found in response
        """
        cookies = dict(response.cookies)
        if not cookies:
            raise CookieError(
                message="No cookies found in response",
                error="COOKIE_NOT_FOUND",
                url=getattr(response, 'url', None)
            )
        return cookies
    
    def _from_http_response(self, response: http.client.HTTPResponse) -> Dict[str, str]:
        """
        Extract cookies from an http.client.HTTPResponse object.
        
        Args:
            response (http.client.HTTPResponse): HTTP response object
            
        Returns:
            Dict[str, str]: Extracted cookies
            
        Raises:
            CookieError: If no cookies found in response
        """
        cookies = self._extract_cookies_from_http_response(response)
        if not cookies:
            raise CookieError(
                message="No Set-Cookie headers found in HTTP response",
                error="COOKIE_NOT_FOUND"
            )
        return cookies
    
    def _from_dict(self, cookie_dict: Dict[str, str]) -> Dict[str, str]:
        """
        Convert a dictionary to cookies.
        
        Args:
            cookie_dict (Dict[str, str]): Dictionary of cookies
            
        Returns:
            Dict[str, str]: Copy of the dictionary
            
        Raises:
            CookieError: If dictionary is empty or contains invalid keys/values
        """
        if not isinstance(cookie_dict, dict):
            raise CookieError(
                message=f"Expected dict, got {type(cookie_dict).__name__}",
                error="INVALID_COOKIE"
            )
        
        if not cookie_dict:
            raise CookieError(
                message="Cannot create Cookie from empty dictionary",
                error="COOKIE_EMPTY"
            )
        
        # Validate keys and values
        for key, value in cookie_dict.items():
            if not isinstance(key, str) or not isinstance(value, str):
                raise CookieError(
                    message=f"Cookie keys and values must be strings. "
                            f"Got key={type(key).__name__}, value={type(value).__name__}",
                    cookie_name=str(key),
                    error="INVALID_COOKIE"
                )
            if not key.strip():
                raise CookieError(
                    message="Cookie name cannot be empty or whitespace",
                    error="INVALID_COOKIE"
                )
        
        return cookie_dict.copy()
    
    def _from_string(self, cookie_string: str) -> Dict[str, str]:
        """
        Parse a cookie string into a dictionary.
        
        Args:
            cookie_string (str): Cookie string in format "key1=value1; key2=value2"
            
        Returns:
            Dict[str, str]: Parsed cookie dictionary
            
        Raises:
            CookieError: If cookie string is empty or malformed
            
        Example:
            >>> cookie = Cookie('session=abc; theme=dark; lang=en')
            >>> cookie.cookies
            {'session': 'abc', 'theme': 'dark', 'lang': 'en'}
        """
        if not cookie_string or not cookie_string.strip():
            raise CookieError(
                message="Cannot parse empty cookie string",
                error="INVALID_COOKIE"
            )
        
        cookies = {}
        parts = cookie_string.split(';')
        
        for part in parts:
            part = part.strip()
            if not part:
                continue
            if '=' in part:
                key, value = part.split('=', 1)
                key = key.strip()
                value = value.strip()
                if not key:
                    raise CookieError(
                        message=f"Invalid cookie format: empty key in '{part}'",
                        error="INVALID_COOKIE"
                    )
                cookies[key] = value
            else:
                raise CookieError(
                    message=f"Invalid cookie format: missing '=' in '{part}'",
                    error="INVALID_COOKIE"
                )
        
        if not cookies:
            raise CookieError(
                message="No valid cookies found in string",
                error="COOKIE_EMPTY"
            )
        
        return cookies
    
    def _from_list(self, cookie_list: List[Union[tuple, dict, str]]) -> Dict[str, str]:
        """
        Convert a list of cookies to a dictionary.
        
        Args:
            cookie_list (List[Union[tuple, dict, str]]): List containing:
                - Tuples: (key, value)
                - Dicts: Cookie dictionaries
                - Strings: "key=value" format
            
        Returns:
            Dict[str, str]: Merged cookie dictionary
            
        Raises:
            CookieError: If list is empty or contains unsupported types
        """
        if not cookie_list:
            raise CookieError(
                message="Cannot create Cookie from empty list",
                error="COOKIE_EMPTY"
            )
        
        cookies = {}
        for idx, item in enumerate(cookie_list):
            try:
                if isinstance(item, tuple) and len(item) == 2:
                    key, value = item
                    if not isinstance(key, str) or not isinstance(value, str):
                        raise CookieError(
                            message=f"Tuple at index {idx} must contain string keys and values",
                            error="INVALID_COOKIE"
                        )
                    cookies[key] = value
                elif isinstance(item, dict):
                    cookies.update(item)
                elif isinstance(item, str):
                    if '=' in item:
                        key, value = item.split('=', 1)
                        cookies[key.strip()] = value.strip()
                    else:
                        raise CookieError(
                            message=f"String at index {idx} is not in 'key=value' format: '{item}'",
                            error="INVALID_COOKIE"
                        )
                else:
                    raise CookieError(
                        message=f"Unsupported type in list at index {idx}: {type(item).__name__}",
                        error="INVALID_COOKIE"
                    )
            except CookieError:
                raise
            except Exception as e:
                raise CookieError(
                    message=f"Error processing list item at index {idx}: {str(e)}",
                    error="INVALID_COOKIE"
                )
        
        if not cookies:
            raise CookieError(
                message="No valid cookies extracted from list",
                error="COOKIE_EMPTY"
            )
        
        return cookies
    
    def _extract_cookies_from_http_response(self, response: http.client.HTTPResponse) -> Dict[str, str]:
        """
        Extract cookies from an http.client.HTTPResponse object.
        
        This method parses Set-Cookie headers and extracts cookie key-value pairs,
        ignoring metadata like domain, path, expires, etc.
        
        Args:
            response (http.client.HTTPResponse): HTTP response object
            
        Returns:
            Dict[str, str]: Extracted cookies
            
        Raises:
            CookieError: If no Set-Cookie headers found
        """
        cookies = {}
        
        # Get all Set-Cookie headers
        headers = response.getheaders()
        set_cookie_found = False
        
        for header_name, header_value in headers:
            if header_name.lower() == 'set-cookie':
                set_cookie_found = True
                # Parse the cookie header
                cookie_parts = header_value.split(';')
                for part in cookie_parts:
                    part = part.strip()
                    # Only parse key=value pairs, ignore metadata like domain, path, etc.
                    if ('=' in part and not part.lower().startswith(
                        ('domain', 'path', 'expires', 'max-age', 'secure', 'httponly', 'samesite')
                    )):
                        key, value = part.split('=', 1)
                        cookies[key.strip()] = value.strip()
        
        if not set_cookie_found:
            raise CookieError(
                message="No Set-Cookie headers found in HTTP response",
                error="COOKIE_NOT_FOUND"
            )
        
        return cookies
    
    # ==================== Validation Methods ====================
    
    def validate(self, max_size: int = None, max_count: int = None) -> 'Cookie':
        """
        Validate cookies and raise CookieError if invalid.
        
        Args:
            max_size (int, optional): Maximum allowed size per cookie in bytes.
                                      Defaults to MAX_COOKIE_SIZE (4096)
            max_count (int, optional): Maximum allowed number of cookies.
                                       Defaults to MAX_COOKIE_COUNT (50)
            
        Returns:
            Cookie: Self instance for method chaining
            
        Raises:
            CookieError: If validation fails
            
        Example:
            >>> cookie = Cookie({'session': 'abc'})
            >>> cookie.validate()
            >>> cookie.validate(max_size=2048, max_count=20)
        """
        if max_size is None:
            max_size = self.MAX_COOKIE_SIZE
        if max_count is None:
            max_count = self.MAX_COOKIE_COUNT
        
        cookies = self.cookies
        
        # Check if cookies are empty
        if not cookies:
            raise CookieError(
                message="Cookie validation failed: no cookies set",
                error="COOKIE_EMPTY",
                url=self._url
            )
        
        # Check number of cookies
        if len(cookies) > max_count:
            raise CookieError(
                message=f"Cookie validation failed: "
                        f"cookie count ({len(cookies)}) exceeds maximum ({max_count})",
                error="TOO_MANY_COOKIES",
                url=self._url
            )
        
        # Check size of each cookie
        for key, value in cookies.items():
            cookie_str = f"{key}={value}"
            cookie_size = len(cookie_str.encode('utf-8'))
            
            if cookie_size > max_size:
                raise CookieError(
                    message=f"Cookie validation failed: "
                            f"cookie '{key}' size ({cookie_size} bytes) "
                            f"exceeds maximum ({max_size} bytes)",
                    cookie_name=key,
                    error="COOKIE_TOO_LARGE",
                    url=self._url
                )
            
            # Check for invalid characters in cookie name
            if not self._is_valid_cookie_name(key):
                raise CookieError(
                    message=f"Cookie validation failed: "
                            f"invalid characters in cookie name '{key}'",
                    cookie_name=key,
                    error="INVALID_COOKIE",
                    url=self._url
                )
        
        return self
    
    def _is_valid_cookie_name(self, name: str) -> bool:
        """
        Check if a cookie name is valid according to RFC 6265.
        
        Args:
            name (str): Cookie name to validate
            
        Returns:
            bool: True if valid, False otherwise
        """
        # RFC 6265: cookie-name = token
        # token = 1*<any CHAR except CTLs or separators>
        # separators = "(" | ")" | "<" | ">" | "@" | "," | ";" | ":" | "\" | <"> | "/" | "[" | "]" | "?" | "=" | "{" | "}" | SP | HT
        
        if not name:
            return False
        
        separators = '()<>@,;:\\"/[]?={} \t'
        
        for char in name:
            # Check for control characters (0-31, 127)
            if ord(char) <= 31 or ord(char) == 127:
                return False
            # Check for separators
            if char in separators:
                return False
        
        return True
    
    # ==================== Helper Methods ====================
    
    def get(self, key: str, default: Optional[str] = None, raise_on_missing: bool = False) -> Optional[str]:
        """
        Get the value of a specific cookie.
        
        Args:
            key (str): Cookie name
            default (Optional[str]): Default value if cookie not found
            raise_on_missing (bool): If True, raise CookieError when cookie not found
            
        Returns:
            Optional[str]: Cookie value or default
            
        Raises:
            CookieError: If raise_on_missing=True and cookie not found
        """
        if key not in self.cookies:
            if raise_on_missing:
                raise CookieError(
                    message=f"Cookie '{key}' not found",
                    cookie_name=key,
                    error="COOKIE_NOT_FOUND",
                    url=self._url
                )
            return default
        return self.cookies[key]
    
    def set(self, key: str, value: str, validate: bool = True) -> 'Cookie':
        """
        Set a cookie value (chainable).
        
        Args:
            key (str): Cookie name
            value (str): Cookie value
            validate (bool): If True, validate the cookie after setting
            
        Returns:
            Cookie: Self instance for method chaining
            
        Raises:
            CookieError: If cookie name is invalid
            
        Example:
            >>> cookie = Cookie({}).set('session', 'abc').set('theme', 'dark')
        """
        if not key or not isinstance(key, str):
            raise CookieError(
                message="Cookie name must be a non-empty string",
                cookie_name=str(key),
                error="INVALID_COOKIE",
                url=self._url
            )
        
        if not isinstance(value, str):
            raise CookieError(
                message=f"Cookie value must be a string, got {type(value).__name__}",
                cookie_name=key,
                error="INVALID_COOKIE",
                url=self._url
            )
        
        self._cookies = self.cookies.copy()
        self._cookies[key] = value
        self.value = self._cookies
        
        if validate:
            # Validate just this cookie
            cookie_size = len(f"{key}={value}".encode('utf-8'))
            if cookie_size > self.MAX_COOKIE_SIZE:
                raise CookieError(
                    message=f"Cannot set cookie '{key}': "
                            f"size ({cookie_size} bytes) exceeds maximum ({self.MAX_COOKIE_SIZE} bytes)",
                    cookie_name=key,
                    error="COOKIE_TOO_LARGE",
                    url=self._url
                )
        
        return self
    
    def remove(self, key: str, raise_on_missing: bool = False) -> 'Cookie':
        """
        Remove a cookie (chainable).
        
        Args:
            key (str): Cookie name to remove
            raise_on_missing (bool): If True, raise CookieError when cookie not found
            
        Returns:
            Cookie: Self instance for method chaining
            
        Raises:
            CookieError: If raise_on_missing=True and cookie not found
        """
        if key not in self.cookies:
            if raise_on_missing:
                raise CookieError(
                    message=f"Cannot remove: cookie '{key}' not found",
                    cookie_name=key,
                    error="COOKIE_NOT_FOUND",
                    url=self._url
                )
        else:
            self._cookies = self.cookies.copy()
            del self._cookies[key]
            self.value = self._cookies
        return self
    
    def clear(self) -> 'Cookie':
        """
        Clear all cookies (chainable).
        
        Returns:
            Cookie: Self instance for method chaining
        """
        self._cookies = {}
        self.value = {}
        return self
    
    def update(self, other: Union[Dict[str, str], 'Cookie'], validate: bool = True) -> 'Cookie':
        """
        Update cookies with another cookie source (chainable).
        
        Args:
            other (Union[Dict[str, str], Cookie]): Cookie dictionary or Cookie instance
            validate (bool): If True, validate after updating
            
        Returns:
            Cookie: Self instance for method chaining
            
        Raises:
            CookieError: If the update source type is not supported or validation fails
        """
        if isinstance(other, Cookie):
            self._cookies = self.cookies.copy()
            self._cookies.update(other.cookies)
        elif isinstance(other, dict):
            # Validate dict items
            for key, value in other.items():
                if not isinstance(key, str) or not isinstance(value, str):
                    raise CookieError(
                        message=f"Update failed: cookie keys and values must be strings. "
                                f"Got key={type(key).__name__}, value={type(value).__name__}",
                        cookie_name=str(key),
                        error="INVALID_COOKIE",
                        url=self._url
                    )
            self._cookies = self.cookies.copy()
            self._cookies.update(other)
        else:
            raise CookieError(
                message=f"Unsupported type for update: {type(other).__name__}. "
                        f"Expected Cookie or dict",
                error="INVALID_COOKIE",
                url=self._url
            )
        
        self.value = self._cookies
        
        if validate:
            self.validate()
        
        return self
    
    def to_string(self) -> str:
        """
        Convert cookies to a string for the Cookie header.
        
        Returns:
            str: Cookie string in "key1=value1; key2=value2" format
            
        Raises:
            CookieError: If no cookies to convert
            
        Example:
            >>> cookie = Cookie({'session': 'abc', 'theme': 'dark'})
            >>> cookie.to_string()
            'session=abc; theme=dark'
        """
        if not self.cookies:
            raise CookieError(
                message="Cannot convert empty cookies to string",
                error="COOKIE_EMPTY",
                url=self._url
            )
        return '; '.join([f"{key}={value}" for key, value in self.cookies.items()])
    
    def to_dict(self) -> Dict[str, str]:
        """
        Convert cookies to a dictionary.
        
        Returns:
            Dict[str, str]: Copy of the cookie dictionary
        """
        return self.cookies.copy()
    
    def to_json(self) -> str:
        """
        Convert cookies to JSON format.
        
        Returns:
            str: JSON string representation of cookies
            
        Raises:
            CookieError: If serialization fails
        """
        try:
            return json.dumps(self.cookies)
        except Exception as e:
            raise CookieError(
                message=f"Failed to serialize cookies to JSON: {str(e)}",
                error="COOKIE_SERIALIZATION_ERROR",
                url=self._url
            )
    
    def set_cookies(self, session: requests.Session, validate: bool = True) -> 'Cookie':
        """
        Apply cookies to a requests Session.
        
        Args:
            session (requests.Session): Session to apply cookies to
            validate (bool): If True, validate cookies before applying
            
        Returns:
            Cookie: Self instance for method chaining
            
        Raises:
            ImportError: If requests library is not installed
            CookieError: If validation fails
        """
        if not status_requests:
            raise ImportError(
                "requests library is not installed. "
                "Install it with: pip install requests"
            )
        
        if validate:
            self.validate()
        
        if not self.cookies:
            raise CookieError(
                message="Cannot apply empty cookies to session",
                error="COOKIE_EMPTY",
                url=self._url
            )
        
        for key, value in self.cookies.items():
            session.cookies.set(key, value)
        
        return self
    
    # ==================== Magic Methods ====================
    
    def __len__(self) -> int:
        """
        Get the number of cookies.
        
        Returns:
            int: Number of cookies
        """
        return len(self.cookies)
    
    def __contains__(self, key: str) -> bool:
        """
        Check if a cookie exists.
        
        Args:
            key (str): Cookie name to check
            
        Returns:
            bool: True if the cookie exists
        """
        return key in self.cookies
    
    def __getitem__(self, key: str) -> str:
        """
        Access cookie using square bracket notation.
        
        Args:
            key (str): Cookie name
            
        Returns:
            str: Cookie value
            
        Raises:
            CookieError: If the cookie doesn't exist
        """
        if key not in self.cookies:
            raise CookieError(
                message=f"Cookie '{key}' not found",
                cookie_name=key,
                error="COOKIE_NOT_FOUND",
                url=self._url
            )
        return self.cookies[key]
    
    def __setitem__(self, key: str, value: str):
        """
        Set cookie using square bracket notation.
        
        Args:
            key (str): Cookie name
            value (str): Cookie value
            
        Raises:
            CookieError: If cookie name or value is invalid
        """
        self.set(key, value)
    
    def __delitem__(self, key: str):
        """
        Delete cookie using square bracket notation.
        
        Args:
            key (str): Cookie name to delete
            
        Raises:
            CookieError: If cookie not found
        """
        self.remove(key, raise_on_missing=True)
    
    def __iter__(self):
        """
        Iterate over cookies.
        
        Returns:
            Iterator: Iterator over cookie items
        """
        return iter(self.cookies.items())
    
    def __repr__(self) -> str:
        """
        Get a string representation of the Cookie object.
        
        Returns:
            str: Representation for debugging
        """
        return f"Cookie({self.cookies})"
    
    def __str__(self) -> str:
        """
        Convert to string (alias for to_string()).
        
        Returns:
            str: Cookie string, or empty string if no cookies
        """
        try:
            return self.to_string()
        except CookieError:
            return ""
    
    def __eq__(self, other) -> bool:
        """
        Compare two Cookie instances or a Cookie with a dict.
        
        Args:
            other (Cookie | dict): Object to compare with
            
        Returns:
            bool: True if cookies are equal
        """
        if isinstance(other, Cookie):
            return self.cookies == other.cookies
        elif isinstance(other, dict):
            return self.cookies == other
        return False
    
    def __bool__(self) -> bool:
        """
        Check if cookies are non-empty.
        
        Returns:
            bool: True if cookies exist
        """
        return bool(self.cookies)
    
    # ==================== Static Methods ====================
    
    @staticmethod
    def from_response(response: Any, validate: bool = False) -> 'Cookie':
        """
        Create a Cookie instance from any response object.
        
        Args:
            response (Any): Response object (requests.Response or http.client.HTTPResponse)
            validate (bool): If True, validate cookies after creation
            
        Returns:
            Cookie: Cookie instance
            
        Raises:
            CookieError: If response doesn't contain cookies
        """
        return Cookie(response, validate=validate)
    
    @staticmethod
    def parse_set_cookie(header_value: str) -> Dict[str, str]:
        """
        Parse a Set-Cookie header value.
        
        Args:
            header_value (str): Set-Cookie header string
            
        Returns:
            Dict[str, str]: Extracted cookie key-value pairs
            
        Raises:
            CookieError: If header is empty or malformed
            
        Example:
            >>> Cookie.parse_set_cookie('session=abc; Path=/; HttpOnly')
            {'session': 'abc'}
        """
        if not header_value or not header_value.strip():
            raise CookieError(
                message="Cannot parse empty Set-Cookie header",
                error="INVALID_COOKIE"
            )
        
        cookies = {}
        parts = header_value.split(';')
        
        for part in parts:
            part = part.strip()
            # Only parse key=value pairs, ignore metadata like domain, path, etc.
            if ('=' in part and not part.lower().startswith(
                ('domain', 'path', 'expires', 'max-age', 'secure', 'httponly', 'samesite')
            )):
                key, value = part.split('=', 1)
                cookies[key.strip()] = value.strip()
        
        if not cookies:
            raise CookieError(
                message=f"No valid cookies found in Set-Cookie header: '{header_value[:50]}...'",
                error="INVALID_COOKIE"
            )
        
        return cookies
    
    @staticmethod
    def merge(*cookies: Union['Cookie', Dict[str, str]], validate: bool = True) -> 'Cookie':
        """
        Merge multiple cookies into one Cookie instance.
        
        Args:
            *cookies (Union[Cookie, Dict]): Variable number of Cookie instances or dictionaries
            validate (bool): If True, validate merged cookies
            
        Returns:
            Cookie: Merged Cookie instance
            
        Raises:
            CookieError: If any argument type is not supported or validation fails
            
        Example:
            >>> c1 = Cookie({'session': 'abc'})
            >>> c2 = Cookie({'theme': 'dark'})
            >>> merged = Cookie.merge(c1, c2, {'lang': 'en'})
            >>> merged.cookies
            {'session': 'abc', 'theme': 'dark', 'lang': 'en'}
        """
        if not cookies:
            raise CookieError(
                message="No cookies provided for merging",
                error="COOKIE_EMPTY"
            )
        
        merged = {}
        for idx, cookie in enumerate(cookies):
            try:
                if isinstance(cookie, Cookie):
                    merged.update(cookie.cookies)
                elif isinstance(cookie, dict):
                    merged.update(cookie)
                else:
                    raise CookieError(
                        message=f"Unsupported type for merge at position {idx}: "
                                f"{type(cookie).__name__}. Expected Cookie or dict",
                        error="INVALID_COOKIE"
                    )
            except CookieError:
                raise
            except Exception as e:
                raise CookieError(
                    message=f"Error merging cookie at position {idx}: {str(e)}",
                    error="INVALID_COOKIE"
                )
        
        result = Cookie(merged)
        
        if validate:
            result.validate()
        
        return result
    
    @staticmethod
    def from_file(filepath: str, validate: bool = True) -> 'Cookie':
        """
        Load cookies from a JSON file.
        
        Args:
            filepath (str): Path to the JSON file
            validate (bool): If True, validate cookies after loading
            
        Returns:
            Cookie: Cookie instance loaded from file
            
        Raises:
            CookieError: If file not found, invalid JSON, or validation fails
            URLError: If file path is invalid
            
        Example:
            >>> cookie = Cookie.from_file('cookies.json')
        """
        if not os.path.exists(filepath):
            raise CookieError(
                message=f"Cookie file not found: {filepath}",
                error="COOKIE_STORE_ERROR"
            )
        
        try:
            with open(filepath, 'r', encoding='utf-8') as f:
                data = json.load(f)
        except json.JSONDecodeError as e:
            raise CookieError(
                message=f"Invalid JSON in cookie file {filepath}: {str(e)}",
                error="COOKIE_SERIALIZATION_ERROR"
            )
        except PermissionError as e:
            raise CookieError(
                message=f"Permission denied reading cookie file {filepath}: {str(e)}",
                error="COOKIE_STORE_ERROR"
            )
        except Exception as e:
            raise CookieError(
                message=f"Error reading cookie file {filepath}: {str(e)}",
                error="COOKIE_STORE_ERROR"
            )
        
        if not isinstance(data, dict):
            raise CookieError(
                message=f"Cookie file must contain a JSON object (dict), "
                        f"got {type(data).__name__}",
                error="INVALID_COOKIE"
            )
        
        return Cookie(data, validate=validate)
    
    def to_file(self, filepath: str, validate: bool = True):
        """
        Save cookies to a JSON file.
        
        Args:
            filepath (str): Path where to save the JSON file
            validate (bool): If True, validate cookies before saving
            
        Raises:
            CookieError: If cookies are empty, validation fails, or file cannot be written
            
        Example:
            >>> cookie.to_file('cookies.json')
        """
        if validate:
            self.validate()
        
        if not self.cookies:
            raise CookieError(
                message="Cannot save empty cookies to file",
                error="COOKIE_EMPTY",
                url=self._url
            )
        
        try:
            # Create directory if it doesn't exist
            directory = os.path.dirname(filepath)
            if directory and not os.path.exists(directory):
                os.makedirs(directory)
            
            with open(filepath, 'w', encoding='utf-8') as f:
                json.dump(self.cookies, f, indent=2)
        except PermissionError as e:
            raise CookieError(
                message=f"Permission denied writing to {filepath}: {str(e)}",
                error="COOKIE_STORE_ERROR",
                url=self._url
            )
        except Exception as e:
            raise CookieError(
                message=f"Error saving cookies to {filepath}: {str(e)}",
                error="COOKIE_STORE_ERROR",
                url=self._url
            )
    
    @staticmethod
    def validate_cookie_string(cookie_string: str) -> bool:
        """
        Check if a cookie string is valid without creating a Cookie instance.
        
        Args:
            cookie_string (str): Cookie string to validate
            
        Returns:
            bool: True if valid
            
        Example:
            >>> Cookie.validate_cookie_string('session=abc; theme=dark')
            True
            >>> Cookie.validate_cookie_string('invalid')
            False
        """
        try:
            Cookie(cookie_string, validate=True)
            return True
        except CookieError:
            return False