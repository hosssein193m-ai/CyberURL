# CyberURL Complete Documentation

Comprehensive documentation for the CyberURL library - a powerful Python toolkit for URL parsing, manipulation, HTTP requests, cookie handling, and security scanning.

---

## Table of Contents

- [Installation & Import](#installation--import)
- [URL Module](#url-module)
    - [Constructor](#constructor)
    - [Component Extraction Methods](#component-extraction-methods)
    - [URL Modification Methods](#url-modification-methods)
    - [HTTP Request Methods](#http-request-methods)
    - [Validation Methods](#validation-methods)
    - [Magic Methods](#magic-methods)
    - [Serialization](#serialization)
- [Request Module](#request-module)
    - [Constructor](#request-constructor)
    - [Core Request Methods](#core-request-methods)
    - [Retry Logic](#retry-logic)
    - [Rate Limit Methods](#rate-limit-methods)
    - [Session Management](#session-management)
    - [Response Information](#response-information)
    - [Status Check Methods](#status-check-methods)
- [Cookie Module](#cookie-module)
    - [Constructor](#cookie-constructor)
    - [Properties](#cookie-properties)
    - [Access Methods](#cookie-access-methods)
    - [Conversion Methods](#cookie-conversion-methods)
    - [Validation Methods](#cookie-validation-methods)
    - [File I/O Methods](#cookie-file-io-methods)
    - [Static Methods](#cookie-static-methods)
    - [Session Integration](#cookie-session-integration)
    - [Magic Methods](#cookie-magic-methods)
- [Security Scanner Module](#security-scanner-module)
    - [Constructor](#scanner-constructor)
    - [Security Check Methods](#security-check-methods)
    - [Overall Risk Calculation](#overall-risk-calculation)
    - [Complete Scan](#complete-scan)
- [Error Handling Module](#error-handling-module)
    - [RedirectError](#redirecterror)
    - [ClientError](#clienterror)
    - [ServerError](#servererror)
    - [SSLError](#sslerror)
    - [ConnectionError](#connectionerror)
    - [URLError](#urlerror)
    - [HTTPError](#httperror)
    - [ContentTooShortError](#contenttooshorterror)
    - [TimeoutError](#timeouterror)
    - [RequestError](#requesterror)
    - [CookieError](#cookieerror)
    - [Helper Functions](#error-helper-functions)
- [Constants Module](#constants-module)
    - [Protocols](#constants-protocols)
    - [HTTP Status Codes](#constants-http-status-codes)
    - [MIME Types](#constants-mime-types)
    - [Character Sets](#constants-character-sets)
    - [Request Methods & Headers](#constants-request-methods--headers)
    - [Timeout Defaults](#constants-timeout-defaults)
- [Helper Functions](#helper-functions-module)
    - [URL Information & Statistics](#url-information--statistics)
    - [Domain Comparison](#domain-comparison)
    - [HTTP Requests](#helper-http-requests)
    - [Cookie Handling](#helper-cookie-handling)
    - [Security Scanning](#helper-security-scanning)

---

## Installation & Import

```python
# Core classes
from cyberurl.URL import URL
from cyberurl.request import Request
from cyberurl.cookie import Cookie
from cyberurl.Security import URLScanner

# Error handling
from cyberurl.errors import (
    RedirectError, ClientError, ServerError,
    SSLError, ConnectionError, URLError, HTTPError,
    ContentTooShortError, TimeoutError, RequestError, CookieError,
    raise_http_error, http_error
)

# Constants
from cyberurl.constants import (
    protocols, default_ports, secure_protocols,
    SECURE_PROTOCOLS, CONDITIONAL_PROTOCOLS, DANGEROUS_PROTOCOLS,
    http, http_errors, http_success, http_redirect,
    mime_types, reserved_chars, unsafe_chars,
    http_methods, common_headers,
    default_timeout, connect_timeout, read_timeout, max_redirects
)

# Helper functions
from cyberurl.utile import (
    get_url_info, get_url_stats, compare_domains,
    get, get2, cookie_url, url_scanner, get_cookies_from_url
)
```

---

## URL Module

The `URL` class provides comprehensive URL parsing, component extraction, modification, validation, and HTTP request capabilities. It inherits from `URLScanner`, combining URL manipulation with security analysis.

**Import:**
```python
from cyberurl.URL import URL
```

---

### Constructor

```python
URL(url: str)
```

**Parameters:**
- `url` (str): The URL string to handle

**Raises:**
- `URLError`: If the URL is invalid or empty

**Initialized Attributes:**
- `url`: Original URL string
- `url_parse`: Parsed URL components from `urlparse`
- `requests`: Response object from last request (initially `None`)
- `code`: HTTP status code from last request (initially `None`)
- `html`: Response content from last request (initially `None`)
- `http`: HTTP related constants
- `protocols`: Supported protocols list

**Example:**
```python
from cyberurl.URL import URL

url = URL("https://www.example.com/path/to/page?q=search#section")
```

---

### Component Extraction Methods

#### `address() -> str`
Gets the full address (URL without scheme).

**Returns:** `str` - URL without the scheme/protocol part

#### `get_protocol() -> str`
Extracts and validates the protocol from the URL.

**Returns:** `str` - The protocol scheme (e.g., `'http'`, `'https'`)

**Raises:** `URLError` - If protocol is missing or unsupported

#### `get_components(Output: str = "dict") -> tuple | list | dict`
Gets URL components in various formats.

**Parameters:**
- `Output` (str): Output format - `'tuple'`, `'tuple.2'`, `'list'`, or `'dict'` (default: `"dict"`)

**Returns:** `tuple | list | dict` - URL components in specified format

**Dictionary Keys:** `scheme`, `netloc`, `path`, `params`, `query`, `fragment`

**Raises:** `ValueError` - If Output parameter is invalid

#### `get_tld(raise_http_error=None) -> str`
Extracts the Top-Level Domain (TLD) from the URL.

**Parameters:**
- `raise_http_error` (callable, optional): Function to call if domain is missing

**Returns:** `str` - The TLD or empty string if not found

**Examples:**
- `https://example.com/path` → `'com'`
- `https://example.co.uk` → `'uk'`
- `https://localhost` → `'localhost'`

#### `get_main_domain(raise_http_error=None) -> str`
Extracts the main domain (second-level domain + TLD) without subdomains. Automatically removes `'www.'` prefix.

**Parameters:**
- `raise_http_error` (callable, optional): Function to call if domain is missing

**Returns:** `str` - The main domain or empty string if not found

**Examples:**
- `https://www.example.com/path` → `'example.com'`
- `https://subdomain.example.co.uk` → `'example.co.uk'`

#### `path_url() -> list[str]`
Gets all path components including empty strings.

**Returns:** `list[str]` - List of path components

#### `path_url2() -> list[str]`
Gets non-empty path components.

**Returns:** `list[str]` - List of non-empty path components

#### `get_path_parts() -> list[str]`
Gets all path parts including the protocol as first element.

**Returns:** `list[str]` - List containing protocol and all path components

#### `get_extension() -> str`
Extracts the file extension from the URL path.

**Returns:** `str` - File extension (lowercase) or empty string if none

#### `fragment_url(remove: bool = False, text: str = None) -> str`
Gets or removes the fragment part of the URL.

**Parameters:**
- `remove` (bool): If `True`, remove the fragment (default: `False`)
- `text` (str, optional): Replacement text when removing

**Returns:** `str` - Fragment string or URL without fragment

#### `query_url(remove: bool = False, text: str = None) -> str`
Gets or removes the query string part of the URL.

**Parameters:**
- `remove` (bool): If `True`, remove the query string (default: `False`)
- `text` (str, optional): Replacement text when removing

**Returns:** `str` - Query string or URL without query

#### `get_base_url() -> str`
Gets the base URL (scheme + netloc).

**Returns:** `str` - Base URL (e.g., `https://example.com/`)

**Examples:**
```python
from cyberurl.URL import URL

url = URL("https://www.example.co.uk/path/file.html?q=search#section")

# Component extraction
print(url.get_protocol())          # 'https'
print(url.get_main_domain())       # 'example.co.uk'
print(url.get_tld())               # 'uk'
print(url.get_extension())         # 'html'
print(url.get_base_url())          # 'https://www.example.co.uk/'
print(url.address())               # 'www.example.co.uk/path/file.html?q=search#section'
print(url.path_url2())             # ['path', 'file.html']
print(url.query_url())             # 'q=search'
print(url.fragment_url())          # 'section'

# Components in different formats
components_dict = url.get_components("dict")
# {'scheme': 'https', 'netloc': 'www.example.co.uk', 'path': '/path/file.html',
#  'params': '', 'query': 'q=search', 'fragment': 'section'}

components_tuple = url.get_components("tuple")
# ('https', 'www.example.co.uk', '/path/file.html', '', 'q=search', 'section')

components_list = url.get_components("list")
# ['https', 'www.example.co.uk', '/path/file.html', '', 'q=search', 'section']
```

---

### URL Modification Methods

#### `protocol(Protocol: str = None) -> str`
Gets or sets the protocol for the URL. Defaults to HTTPS if no protocol exists.

**Parameters:**
- `Protocol` (str, optional): Protocol to set (e.g., `'http'`, `'https'`, `'ftp'`)

**Returns:** `str` - Current or newly set protocol (without `'://'`)

**Raises:** `URLError` - If specified protocol is not supported

#### `update(new_url: str)`
Updates the URL and resets all related attributes.

**Parameters:**
- `url` (str): New URL string to set

#### `update_domain(new_domain: str) -> str`
Replaces the domain in the URL.

**Parameters:**
- `new_domain` (str): New domain to use

**Returns:** `str` - Updated URL with new domain

#### `update_protocol(new_protocol: str) -> str`
Replaces the protocol in the URL.

**Parameters:**
- `new_protocol` (str): New protocol to use

**Returns:** `str` - Updated URL with new protocol

#### `append(text: str) -> str`
Appends a path segment to the URL.

**Parameters:**
- `text` (str): Text to append

**Returns:** `str` - Updated URL with appended segment

#### `join(*args) -> str`
Joins multiple path segments to the URL.

**Parameters:**
- `*args`: Variable number of path segments

**Returns:** `str` - URL with all segments joined

#### `remove(value: str, update: bool = False) -> str`
Removes a specific path segment from the URL by its value (first occurrence).

**Parameters:**
- `value` (str): Path segment value to remove
- `update` (bool): If `True`, update current URL instance (default: `False`)

**Returns:** `str` - Modified URL with segment removed

**Raises:** `ValueError` - If path segment not found

#### `replace(old: str, new: str, update: bool = False) -> str`
Replaces a path segment with a new value.

**Parameters:**
- `old` (str): Old path segment to replace
- `new` (str): New path segment value
- `update` (bool): If `True`, update current URL instance (default: `False`)

**Returns:** `str` - URL with segment replaced

#### `remove_last_path(update: bool = False) -> str`
Removes the last path segment from the URL.

**Parameters:**
- `update` (bool): If `True`, update current URL instance (default: `False`)

**Returns:** `str` - URL with last path segment removed

#### `pop(index: int, update: bool = False) -> str`
Removes a path segment at the specified index.

**Parameters:**
- `index` (int): Index of path segment to remove
- `update` (bool): If `True`, update current URL instance (default: `False`)

**Returns:** `str` - URL with specified segment removed

#### `normalize() -> str`
Normalizes the URL by stripping trailing slashes and lowercasing the netloc.

**Returns:** `str` - Normalized URL

#### `strip() -> str`
Returns a copy of the URL with leading and trailing whitespace removed.

**Returns:** `str` - Stripped URL string

#### `rebuild_url(components) -> str`
Reconstructs a URL from its components using `urlunparse`.

**Parameters:**
- `components`: URL components in format expected by `urlunparse`

**Returns:** `str` - Reconstructed URL

**Examples:**
```python
from cyberurl.URL import URL

url = URL("https://www.example.com/blog/post/1")

# Path manipulation
print(url.append("comments"))              # https://www.example.com/blog/post/1/comments
print(url.join("api", "v2", "users"))      # https://www.example.com/api/v2/users
print(url.remove("blog"))                  # https://www.example.com/post/1
print(url.replace("post", "article"))      # https://www.example.com/blog/article/1
print(url.remove_last_path())              # https://www.example.com/blog/post
print(url.pop(1))                          # https://www.example.com/post/1

# Domain and protocol updates
print(url.update_domain("new-domain.org")) # https://www.new-domain.org/blog/post/1
print(url.update_protocol("http"))         # http://www.example.com/blog/post/1

# Protocol setting
url2 = URL("example.com/path")
print(url2.protocol())                     # 'https' (defaults to https)
print(url2.protocol("http"))               # 'http'

# Normalization
url3 = URL("HTTPS://WWW.EXAMPLE.COM/PATH/")
print(url3.normalize())                    # https://www.example.com/path

# Operator overloading for path joining
new_url = url / "api" / "v1"              # https://www.example.com/blog/post/1/api/v1
```

---

### HTTP Request Methods

#### `request(decode: str = 'utf-8', *args, **kwargs)`
Sends an HTTP request to the URL. Uses `'requests'` library if available, falls back to `urllib`.

**Parameters:**
- `decode` (str): Character encoding for response (default: `'utf-8'`, urllib only)
- `*args`: Passed to `requests.get()` or `Request()`
- `**kwargs`: Passed to `requests.get()` or `urlopen()` (timeout, headers, cookies, verify)

**Returns:** `requests.Response | http.client.HTTPResponse` - Response object

**Raises:** `Exception` - Any request exception (logged and re-raised)

**Updated Attributes:** `self.response`, `self.code`, `self.html`

#### `status_url() -> int`
Gets the HTTP status code for the URL. Sends request if not already done.

**Returns:** `int` - HTTP status code

#### `html_url() -> str`
Gets the HTML content from the URL. Sends request if not already done.

**Returns:** `str` - HTML content as string

#### `test_url() -> int`
Tests the URL by checking its HTTP status.

**Returns:** `int` - 200 if successful

**Raises:**
- `ClientError` - For 404 errors
- `ServerError` - For 500 errors
- `ConnectionError` - For other connection errors

**Examples:**
```python
from cyberurl.URL import URL

url = URL("https://api.github.com/users/octocat")

# Simple request
response = url.request(timeout=10)
print(url.code)          # 200
print(url.html[:100])    # First 100 chars of HTML

# With custom headers
response = url.request(
    headers={'Authorization': 'Bearer token123'},
    timeout=15
)

# Check status without making new request
status = url.status_url()
print(status)  # 200

# Test URL (raises exceptions on errors)
url.test_url()  # Returns 200 or raises ClientError/ServerError/ConnectionError
```

---

### Validation Methods

#### `is_www() -> bool`
Checks if the URL contains `'www'`.

**Returns:** `bool` - `True` if `'www'` is present

#### `is_valid() -> bool`
Checks if the URL is valid (has both scheme and netloc).

**Returns:** `bool` - `True` if URL has scheme and netloc

#### `is_secure() -> bool`
Checks if the URL uses a secure protocol.

**Returns:** `bool` - `True` if protocol is `'https'`, `'wss'`, or `'ftps'`

#### `validate_url() -> dict[str, bool]`
Performs comprehensive validation of URL components.

**Returns:** Dictionary with validation results:
- `has_protocol`: Has scheme/protocol
- `has_domain`: Has network location
- `has_path`: Has path
- `has_query`: Has query parameters
- `has_fragment`: Has fragment/anchor
- `has_spaces`: Contains spaces (invalid)
- `has_double_slash`: Path contains `'//'`
- `is_secure`: Uses HTTPS/WSS/FTPS
- `protocol_valid`: Protocol is supported
- `domain_valid`: Domain has valid format (contains dot)

**Examples:**
```python
from cyberurl.URL import URL

url = URL("https://www.example.com/path?q=value#section")

print(url.is_valid())     # True
print(url.is_secure())    # True
print(url.is_www())       # True

# Comprehensive validation
validation = url.validate_url()
# {
#     'has_protocol': True,
#     'has_domain': True,
#     'has_path': True,
#     'has_query': True,
#     'has_fragment': True,
#     'has_spaces': False,
#     'has_double_slash': False,
#     'is_secure': True,
#     'protocol_valid': True,
#     'domain_valid': True
# }
```

---

### Magic Methods

The `URL` class supports Python's magic methods for intuitive interaction:

| Method | Description | Example |
|--------|-------------|---------|
| `__str__()` | Returns URL as string | `str(url)` |
| `__repr__()` | Formal representation | `repr(url)` |
| `__len__()` | URL string length | `len(url)` |
| `__contains__(item)` | Substring check | `'example' in url` |
| `__eq__(other)` | Equality comparison | `url1 == url2` |
| `__ne__(other)` | Inequality comparison | `url1 != url2` |
| `__add__(other)` | String concatenation | `url + '/path'` |
| `__radd__(other)` | Right-side concat | `'prefix_' + url` |
| `__mul__(times)` | URL repetition | `url * 2` |
| `__rmul__(times)` | Right-side multiply | `2 * url` |
| `__getitem__(key)` | Indexing/slicing | `url[0:10]` |
| `__iter__()` | Character iteration | `for ch in url:` |
| `__hash__()` | Hash for dict keys | `{url: "value"}` |
| `__enter__()` | Context manager entry | `with URL(...) as url:` |
| `__exit__()` | Context manager exit | Cleanup resources |
| `__copy__()` | Shallow copy | `copy.copy(url)` |
| `__deepcopy__()` | Deep copy | `copy.deepcopy(url)` |
| `__format__()` | Format specifiers | `f"{url:protocol}"` |
| `__truediv__(other)` | Path joining | `url / 'api' / 'v1'` |

**Format Specifiers:**
- `'path'`: Returns path as list → `f"{url:path}"`
- `'domain'`: Returns domain → `f"{url:domain}"`
- `'protocol'`: Returns protocol → `f"{url:protocol}"`
- Default: Returns full URL string

**Examples:**
```python
from cyberurl.URL import URL

url = URL("https://example.com/api")

# String operations
print(str(url))           # 'https://example.com/api'
print(repr(url))          # "URL('https://example.com/api')"
print(len(url))           # 24
print('example' in url)   # True

# Equality
url2 = URL("https://example.com/api")
print(url == url2)        # True
print(url == "https://example.com/api")  # True

# Indexing and slicing
print(url[0:5])           # 'https'
print(url[8])             # 'e'

# Iteration
for char in url:
    print(char, end='')   # https://example.com/api

# Context manager
with URL("https://api.example.com") as u:
    response = u.request()
    print(u.code)

# Copy support
import copy
url_copy = copy.deepcopy(url)

# Format specifiers
print(f"{url:protocol}")  # 'https'
print(f"{url:domain}")    # 'example.com'
print(f"{url:path}")      # ['']

# Hashable (can be dict key)
url_dict = {url: "value"}

# Path joining with operator
new_url = url / "v1" / "users"
print(new_url)            # https://example.com/api/v1/users
```

---

### Serialization

#### `to_json() -> dict`
Converts URL data to a JSON-serializable dictionary.

**Returns:** Dictionary containing:
- `URL`: The URL string
- `code request`: HTTP status code
- `base_url`: Base URL
- `data url`: URL components dictionary
- `validate url`: Validation results

**Example:**
```python
from cyberurl.URL import URL

url = URL("https://example.com/api")
json_data = url.to_json()
# {
#     'URL': 'https://example.com/api',
#     'code request': None,
#     'base_url': 'https://example.com/',
#     'data url': {
#         'scheme': 'https',
#         'netloc': 'example.com',
#         'path': '/api',
#         'params': '',
#         'query': '',
#         'fragment': ''
#     },
#     'validate url': {
#         'has_protocol': True,
#         'has_domain': True,
#         ...
#     }
# }
```

---

## Request Module

The `Request` class provides advanced HTTP request handling with automatic retries, exponential backoff, rate limit detection, and session management.

**Import:**
```python
from cyberurl.request import Request
```

---

### Request Constructor

```python
Request(url: URL, max_retries: int = 3, backoff_factor: float = 0.5)
```

**Parameters:**
- `url` (URL): URL object containing the target URL
- `max_retries` (int): Maximum number of retries for failed requests (default: `3`)
- `backoff_factor` (float): Exponential backoff factor for retries (default: `0.5`)

**Raises:**
- `TypeError`: If url is not a URL object
- `ValueError`: If the URL is empty or invalid

**Initialized Attributes:**
- `url`: The URL object to make requests to
- `max_retries`: Maximum retry count
- `backoff_factor`: Exponential backoff factor
- `session`: Persistent session for connection pooling (None if requests unavailable)
- Response attributes: `response`, `error`, `status_code`, `response_time`, `request_time`
- `_response_data`: Parsed response data
- `_response_headers`: Last response headers
- `_response_url`: Final URL after redirects
- `_rate_limit_info`: Cached rate limit information
- `_retry_count`: Number of retries performed

**Session Configuration (if requests available):**
- Default User-Agent: Chrome 120.0.0.0 on Windows 10

**Example:**
```python
from cyberurl.URL import URL
from cyberurl.request import Request

url = URL("https://api.example.com/data")
handler = Request(url, max_retries=3, backoff_factor=0.5)
```

---

### Core Request Methods

#### `fetch_url(use_custom_headers: bool = False, headers: Optional[Dict] = None, timeout: int = 30, allow_redirects: bool = True, stream: bool = False) -> Union[requests.Response, Any]`
Performs an HTTP GET request with automatic retry logic.

**Parameters:**
- `use_custom_headers` (bool): Whether to use custom headers (default: `False`)
- `headers` (Optional[Dict]): Custom HTTP headers (default: Chrome User-Agent)
- `timeout` (int): Request timeout in seconds (default: `30`)
- `allow_redirects` (bool): Whether to follow redirects (default: `True`)
- `stream` (bool): Whether to stream the response (default: `False`)

**Returns:** Response object on successful request

**Raises:**
- `TimeoutError`: If the request times out
- `ConnectionError`: If connection to server fails
- `ClientError`: For HTTP 4xx client errors
- `ServerError`: For HTTP 5xx server errors
- `RedirectError`: For redirect-related issues
- `RequestError`: For general request failures
- `URLError`: For URL-related issues
- `SSLError`: For SSL/TLS certificate issues

**Error Handling Flow:**
| Error Type | Behavior |
|------------|----------|
| Timeout | Retries with backoff if within max_retries |
| Connection Error | Retries with backoff if within max_retries |
| SSL Error | Does not retry, raises immediately |
| Client Error (4xx) | Raises immediately without retry (except 429) |
| Server Error (5xx) | Retries with backoff if within max_retries |
| Too Many Redirects | Raises immediately |
| Invalid URL | Raises immediately |
| Rate Limit (429) | Retries if within max_retries |

#### `execute_request(method: str = "GET", headers: Optional[Dict] = None, proxies: Optional[Dict] = None, auth: Optional[tuple] = None, data: Optional[Dict] = None, json_data: Optional[Dict] = None, timeout: int = 30, stream: bool = False, allow_redirects: bool = True) -> Union[requests.Response, Any]`
Executes an HTTP request with customizable configurations.

**Parameters:**
- `method` (str): HTTP method - GET, POST, PUT, DELETE, PATCH, HEAD, OPTIONS (default: `"GET"`)
- `headers` (Optional[Dict]): Custom HTTP headers
- `proxies` (Optional[Dict]): Proxy configuration
- `auth` (Optional[tuple]): Basic authentication (username, password)
- `data` (Optional[Dict]): Form data payload
- `json_data` (Optional[Dict]): JSON data payload
- `timeout` (int): Request timeout in seconds (default: `30`)
- `stream` (bool): Whether to stream the response (default: `False`)
- `allow_redirects` (bool): Whether to follow redirects (default: `True`)

**Returns:** Response object on successful request

**Raises:**
- `ValueError`: If the HTTP method is unsupported
- Same error types as `fetch_url()`

**Supported HTTP Methods:** GET, POST, PUT, DELETE, PATCH, HEAD, OPTIONS

**Examples:**
```python
from cyberurl.URL import URL
from cyberurl.request import Request

url = URL("https://httpbin.org")
handler = Request(url)

# Simple GET request
response = handler.fetch_url(timeout=30)
print(f"Status: {handler.status_code}")
print(f"Response time: {handler.response_time:.2f}s")
print(f"Success: {handler.is_success()}")

# POST request with JSON
response = handler.execute_request(
    method="POST",
    json_data={"name": "test", "value": 123},
    headers={"Authorization": "Bearer token123"}
)

# PUT request with authentication
response = handler.execute_request(
    method="PUT",
    auth=("username", "password"),
    data={"key": "updated_value"}
)
```

---

### Retry Logic

#### `_should_retry(error: Exception) -> bool`
Determines if a request should be retried based on the error.

**Parameters:**
- `error` (Exception): The error that occurred

**Returns:** `bool` - `True` if should retry, `False` otherwise

**Retryable Conditions:**
- Retry count is less than `max_retries`
- Error is `ConnectionError`, `TimeoutError`, or `SSLError`
- Error has HTTP code 5xx (server errors)
- Error has HTTP code 429 (rate limiting)

**Non-Retryable Conditions:**
- Max retries reached
- Client errors (4xx) - except 429
- SSL errors (will not retry)

#### `_calculate_backoff() -> float`
Calculates backoff time for retries using exponential backoff.

**Formula:** `backoff_factor * (2 ^ (retry_count - 1))`

**Returns:** `float` - Backoff time in seconds

**Example:**
```python
from cyberurl.URL import URL
from cyberurl.request import Request

url = URL("https://unstable-api.example.com")
handler = Request(url, max_retries=5, backoff_factor=1.0)

# With max_retries=5 and backoff_factor=1.0:
# Retry 1: wait 1.0s
# Retry 2: wait 2.0s
# Retry 3: wait 4.0s
# Retry 4: wait 8.0s
# Retry 5: wait 16.0s
response = handler.fetch_url()
```

---

### Rate Limit Methods

#### `get_rate_limit_info() -> Dict[str, Union[int, str, None]]`
Extracts rate limit information from the last response headers.

**Returns:** Dict containing rate limit information:
- `retry_after`: Seconds to wait before retrying
- `remaining`: Remaining requests
- `limit`: Total request limit
- `reset`: Timestamp when limit resets
- `used`: Requests used
- `requests_made`: Calculated as `limit - remaining`

#### `is_rate_limited() -> bool`
Checks if the last request was rate limited.

**Returns:** `bool` - `True` if status code is 429 or rate limit headers indicate exhaustion

#### `get_retry_after() -> Optional[int]`
Gets the retry-after value from rate limit headers.

**Returns:** `Optional[int]` - Seconds to wait before retrying, or `None` if not available

**Monitored Headers:**
| Header Key | Data Key |
|------------|----------|
| `retry-after` | `retry_after` |
| `x-ratelimit-remaining` | `remaining` |
| `x-ratelimit-limit` | `limit` |
| `x-ratelimit-reset` | `reset` |
| `x-ratelimit-used` | `used` |

**Example:**
```python
from cyberurl.URL import URL
from cyberurl.request import Request

url = URL("https://api.github.com/users/octocat")
handler = Request(url)

response = handler.fetch_url()

# Check rate limits
rate_info = handler.get_rate_limit_info()
if rate_info:
    print(f"Rate limit remaining: {rate_info.get('remaining')}")
    print(f"Rate limit total: {rate_info.get('limit')}")

if handler.is_rate_limited():
    retry_after = handler.get_retry_after()
    print(f"Rate limited! Retry after {retry_after} seconds")
```

---

### Session Management

#### `session_manager(headers: Optional[Dict] = None, cookies: Optional[Dict] = None) -> Generator[requests.Session, None, None]`
Context manager for requests Session with custom headers and cookies.

**Parameters:**
- `headers` (Optional[Dict]): HTTP headers for all requests
- `cookies` (Optional[Dict]): Cookies to persist across requests

**Yields:** `requests.Session` - Configured Session object

**Raises:** `RuntimeError` - If requests library is not available

#### `close()`
Closes the persistent session and releases resources.

#### `reset()`
Resets all response attributes to initial state. Useful for reusing the same handler for multiple requests.

**Context Manager Support:**
```python
with Request(URL("https://example.com")) as req:
    response = req.fetch_url()
# Session automatically closed on exit
```

**Example:**
```python
from cyberurl.URL import URL
from cyberurl.request import Request

url = URL("https://api.example.com")
handler = Request(url)

# Use session manager for multiple requests with shared cookies
with handler.session_manager(
    headers={"Authorization": "Bearer token123"},
    cookies={"session_id": "abc123"}
) as session:
    response1 = session.get("https://api.example.com/data1")
    response2 = session.get("https://api.example.com/data2")
    response3 = session.post("https://api.example.com/data3", json={"key": "value"})

# Reset handler for reuse
handler.reset()

# Use as context manager
with Request(URL("https://example.com")) as req:
    response = req.fetch_url()
    print(req.status_code)
```

---

### Response Information

#### `get_response_info() -> Dict`
Gets complete information about the last request.

**Returns:** Dictionary containing:
- `url`: Final URL after redirects
- `status_code`: HTTP status code
- `response_time`: Time taken for request
- `request_time`: Timestamp of request
- `headers`: Response headers
- `data`: Parsed response data
- `error`: Error message string (or `None`)
- `success`: Whether request was successful
- `retry_count`: Number of retries performed
- `rate_limit_info`: Rate limit information

**Properties:**
| Property | Type | Description |
|----------|------|-------------|
| `response_data` | Any | Parsed response data |
| `response_headers` | Dict | Last response headers |
| `response_url` | str | Final URL after redirects |
| `retry_count` | int | Number of retries performed |

**Example:**
```python
from cyberurl.URL import URL
from cyberurl.request import Request

url = URL("https://api.github.com/users/octocat")
handler = Request(url)

response = handler.fetch_url()

# Get complete response info
info = handler.get_response_info()
print(f"Final URL: {info['url']}")
print(f"Status: {info['status_code']}")
print(f"Response time: {info['response_time']:.2f}s")
print(f"Success: {info['success']}")
print(f"Retries: {info['retry_count']}")
print(f"Rate limit remaining: {info['rate_limit_info'].get('remaining')}")

# Access properties
print(f"Response headers: {handler.response_headers}")
print(f"Final URL after redirects: {handler.response_url}")
```

---

### Status Check Methods

| Method | Returns | Description |
|--------|---------|-------------|
| `is_success()` | `bool` | `True` if no error and status is 2xx |
| `is_client_error()` | `bool` | `True` if status code is 4xx |
| `is_server_error()` | `bool` | `True` if status code is 5xx |
| `is_redirect()` | `bool` | `True` if status code is 3xx |

**Example:**
```python
from cyberurl.URL import URL
from cyberurl.request import Request

url = URL("https://httpbin.org/status/404")
handler = Request(url)

try:
    response = handler.fetch_url()
except Exception:
    pass

# Check response status
if handler.is_success():
    print("Request successful!")
elif handler.is_client_error():
    print(f"Client error: {handler.status_code}")
elif handler.is_server_error():
    print(f"Server error: {handler.status_code}")
elif handler.is_redirect():
    print(f"Redirect: {handler.status_code}")
```

---

## Cookie Module

The `Cookie` class provides a flexible interface for handling HTTP cookies from various sources with comprehensive validation and manipulation capabilities.

**Import:**
```python
from cyberurl.cookie import Cookie
```

---

### Cookie Constructor

```python
Cookie(value: Any, validate: bool = False, url: str = None)
```

**Parameters:**
- `value` (Any): Input data that can be:
    - `URL`: Fetches cookies from the URL by making a request
    - `Cookie`: Copies from another Cookie instance
    - `requests.Response`: Extracts cookies from a Response object
    - `http.client.HTTPResponse`: Extracts cookies from an HTTP response
    - `dict`: Uses the dictionary as-is
    - `str`: Parses cookie string (e.g., `"name=value; session=123"`)
    - `list`: List of tuples, dicts, or cookie strings
- `validate` (bool): If `True`, validate cookies after initialization (default: `False`)
- `url` (str, optional): URL associated with these cookies for error reporting

**Raises:**
- `CookieError`: If validation fails and validate=True, or input type is unsupported
- `TypeError`: If the input type is not supported

**Class-Level Constants:**
- `MAX_COOKIE_SIZE`: 4096 bytes (4KB per cookie, RFC 6265 recommendation)
- `MAX_COOKIE_COUNT`: 50 (Maximum cookies per domain, RFC 6265 recommendation)

**Examples:**
```python
from cyberurl.URL import URL
from cyberurl.cookie import Cookie
import requests

# From URL
cookie = Cookie(URL('https://example.com'))

# From string with validation
cookie = Cookie('session=abc123; theme=dark', validate=True)

# From dictionary
cookie = Cookie({'session': 'abc123', 'theme': 'dark'})

# From requests response
response = requests.get('https://example.com')
cookie = Cookie(response)

# From list of various types
cookie = Cookie([
    ('key1', 'value1'),
    {'key2': 'value2'},
    'key3=value3'
])
```

---

### Cookie Properties

#### `cookies -> Dict[str, str]`
Access cookies as a dictionary. Lazily initializes from `value` on first access.

**Returns:** `Dict[str, str]` - The cookie dictionary

**Raises:** `CookieError` - If cookies are empty and accessed

---

### Cookie Access Methods

#### `get(key: str, default: Optional[str] = None, raise_on_missing: bool = False) -> Optional[str]`
Gets the value of a specific cookie.

**Parameters:**
- `key` (str): Cookie name
- `default` (Optional[str]): Default value if cookie not found
- `raise_on_missing` (bool): If `True`, raise CookieError when cookie not found

**Returns:** `Optional[str]` - Cookie value or default

**Raises:** `CookieError` - If `raise_on_missing=True` and cookie not found (`COOKIE_NOT_FOUND`)

#### `set(key: str, value: str, validate: bool = True) -> Cookie`
Sets a cookie value (chainable).

**Parameters:**
- `key` (str): Cookie name (must be non-empty string)
- `value` (str): Cookie value (must be string)
- `validate` (bool): If `True`, validate the cookie after setting

**Returns:** `Cookie` - Self instance for method chaining

**Raises:** `CookieError` - If cookie name/value is invalid or cookie too large

#### `remove(key: str, raise_on_missing: bool = False) -> Cookie`
Removes a cookie (chainable).

**Parameters:**
- `key` (str): Cookie name to remove
- `raise_on_missing` (bool): If `True`, raise CookieError when cookie not found

**Returns:** `Cookie` - Self instance for method chaining

**Raises:** `CookieError` - If `raise_on_missing=True` and cookie not found (`COOKIE_NOT_FOUND`)

#### `clear() -> Cookie`
Clears all cookies (chainable).

**Returns:** `Cookie` - Self instance for method chaining

#### `update(other: Union[Dict[str, str], Cookie], validate: bool = True) -> Cookie`
Updates cookies with another cookie source (chainable).

**Parameters:**
- `other` (Union[Dict[str, str], Cookie]): Cookie dictionary or Cookie instance
- `validate` (bool): If `True`, validate after updating

**Returns:** `Cookie` - Self instance for method chaining

**Raises:** `CookieError` - If update source type is not supported or validation fails

**Examples:**
```python
from cyberurl.cookie import Cookie

# Create and chain operations
cookie = (Cookie({})
    .set('session', 'abc')
    .set('theme', 'dark')
    .set('lang', 'en')
    .validate()
)

# Get with default
value = cookie.get('missing_key', 'default_value')
print(value)  # 'default_value'

# Get with exception on missing
try:
    value = cookie.get('missing_key', raise_on_missing=True)
except CookieError as e:
    print(e)

# Remove and clear
cookie.remove('theme')
print(len(cookie))  # 2
cookie.clear()
print(bool(cookie))  # False

# Update with dict or another Cookie
cookie.update({'new_key': 'new_value'})
cookie.update(Cookie({'another': 'value'}))
```

---

### Cookie Conversion Methods

#### `to_string() -> str`
Converts cookies to a string for the Cookie header.

**Returns:** `str` - Cookie string in `"key1=value1; key2=value2"` format

**Raises:** `CookieError` - If no cookies to convert (`COOKIE_EMPTY`)

#### `to_dict() -> Dict[str, str]`
Converts cookies to a dictionary.

**Returns:** `Dict[str, str]` - Copy of the cookie dictionary

#### `to_json() -> str`
Converts cookies to JSON format.

**Returns:** `str` - JSON string representation of cookies

**Raises:** `CookieError` - If serialization fails (`COOKIE_SERIALIZATION_ERROR`)

**Examples:**
```python
from cyberurl.cookie import Cookie

cookie = Cookie({'session': 'abc123', 'theme': 'dark', 'lang': 'en'})

# String format (for Cookie header)
cookie_str = cookie.to_string()
print(cookie_str)  # 'session=abc123; theme=dark; lang=en'

# Dictionary
cookie_dict = cookie.to_dict()
print(cookie_dict)  # {'session': 'abc123', 'theme': 'dark', 'lang': 'en'}

# JSON
cookie_json = cookie.to_json()
print(cookie_json)  # '{"session": "abc123", "theme": "dark", "lang": "en"}'
```

---

### Cookie Validation Methods

#### `validate(max_size: int = None, max_count: int = None) -> Cookie`
Validates cookies and raises CookieError if invalid.

**Parameters:**
- `max_size` (int, optional): Maximum allowed size per cookie in bytes (default: `4096`)
- `max_count` (int, optional): Maximum allowed number of cookies (default: `50`)

**Returns:** `Cookie` - Self instance for method chaining

**Raises:** `CookieError` - If validation fails:
- `COOKIE_EMPTY`: No cookies set
- `TOO_MANY_COOKIES`: Count exceeds maximum
- `COOKIE_TOO_LARGE`: Cookie size exceeds maximum
- `INVALID_COOKIE`: Invalid characters in cookie name

#### `validate_cookie_string(cookie_string: str) -> bool` (Static Method)
Checks if a cookie string is valid without creating a Cookie instance.

**Parameters:**
- `cookie_string` (str): Cookie string to validate

**Returns:** `bool` - `True` if valid

**Example:**
```python
from cyberurl.cookie import Cookie

cookie = Cookie({'session': 'abc'})

# Validate with defaults
cookie.validate()

# Validate with custom limits
cookie.validate(max_size=2048, max_count=20)

# Validate a string without creating instance
is_valid = Cookie.validate_cookie_string('session=abc; theme=dark')
print(is_valid)  # True

is_valid = Cookie.validate_cookie_string('invalid')
print(is_valid)  # False
```

---

### Cookie File I/O Methods

#### `to_file(filepath: str, validate: bool = True)`
Saves cookies to a JSON file.

**Parameters:**
- `filepath` (str): Path where to save the JSON file
- `validate` (bool): If `True`, validate cookies before saving

**Raises:** `CookieError` - If cookies are empty, validation fails, or file cannot be written:
- `COOKIE_EMPTY`: No cookies to save
- `COOKIE_STORE_ERROR`: Permission denied or write error

**Features:**
- Creates parent directories if they don't exist
- Saves with JSON indentation of 2 spaces

#### `from_file(filepath: str, validate: bool = True) -> Cookie` (Static Method)
Loads cookies from a JSON file.

**Parameters:**
- `filepath` (str): Path to the JSON file
- `validate` (bool): If `True`, validate cookies after loading

**Returns:** `Cookie` - Cookie instance loaded from file

**Raises:** `CookieError` - If file not found, invalid JSON, or validation fails:
- `COOKIE_STORE_ERROR`: File not found, permission denied, or read error
- `COOKIE_SERIALIZATION_ERROR`: Invalid JSON format
- `INVALID_COOKIE`: File contains non-dict data

**Example:**
```python
from cyberurl.cookie import Cookie

cookie = Cookie({'session': 'abc123', 'theme': 'dark'})

# Save to file
cookie.to_file('cookies.json')

# Load from file
loaded = Cookie.from_file('cookies.json')
print(loaded.to_dict())  # {'session': 'abc123', 'theme': 'dark'}

# Load with validation
cookie = Cookie.from_file('cookies.json', validate=True)
```

---

### Cookie Static Methods

#### `parse_set_cookie(header_value: str) -> Dict[str, str]`
Parses a Set-Cookie header value, extracting key-value pairs and ignoring metadata.

**Parameters:**
- `header_value` (str): Set-Cookie header string

**Returns:** `Dict[str, str]` - Extracted cookie key-value pairs

**Raises:** `CookieError` - If header is empty or malformed:
- `INVALID_COOKIE`: Empty header or no valid cookies found

**Ignored Attributes:** domain, path, expires, max-age, secure, httponly, samesite

#### `from_response(response: Any, validate: bool = False) -> Cookie`
Creates a Cookie instance from any response object.

**Parameters:**
- `response` (Any): Response object (requests.Response or http.client.HTTPResponse)
- `validate` (bool): If `True`, validate cookies after creation

**Returns:** `Cookie` - Cookie instance

#### `merge(*cookies: Union[Cookie, Dict[str, str]], validate: bool = True) -> Cookie`
Merges multiple cookies into one Cookie instance.

**Parameters:**
- `*cookies` (Union[Cookie, Dict]): Variable number of Cookie instances or dictionaries
- `validate` (bool): If `True`, validate merged cookies

**Returns:** `Cookie` - Merged Cookie instance

**Raises:** `CookieError` - If any argument type is not supported or validation fails

**Examples:**
```python
from cyberurl.cookie import Cookie

# Parse Set-Cookie header
parsed = Cookie.parse_set_cookie(
    'session_id=abc123; Path=/; HttpOnly; Secure; SameSite=Strict'
)
print(parsed)  # {'session_id': 'abc123'}

# Create from response
import requests
response = requests.get('https://example.com')
cookie = Cookie.from_response(response)

# Merge multiple cookies
c1 = Cookie({'session': 'abc'})
c2 = Cookie({'theme': 'dark'})
merged = Cookie.merge(c1, c2, {'lang': 'en'})
print(merged.to_dict())  # {'session': 'abc', 'theme': 'dark', 'lang': 'en'}
```

---

### Cookie Session Integration

#### `set_cookies(session: requests.Session, validate: bool = True) -> Cookie`
Applies cookies to a requests Session.

**Parameters:**
- `session` (requests.Session): Session to apply cookies to
- `validate` (bool): If `True`, validate cookies before applying

**Returns:** `Cookie` - Self instance for method chaining

**Raises:**
- `ImportError`: If requests library is not installed
- `CookieError`: If validation fails or cookies empty

**Example:**
```python
from cyberurl.cookie import Cookie
import requests

cookie = Cookie({'session': 'abc123', 'token': 'xyz789'})
session = requests.Session()

# Apply cookies to session
cookie.set_cookies(session)

# Now all requests from this session will include the cookies
response = session.get('https://example.com/protected')
```

---

### Cookie Magic Methods

| Method | Description | Example |
|--------|-------------|---------|
| `__len__()` | Number of cookies | `len(cookie)` |
| `__contains__(key)` | Check if cookie exists | `'session' in cookie` |
| `__getitem__(key)` | Access cookie value | `cookie['session']` |
| `__setitem__(key, value)` | Set cookie value | `cookie['session'] = 'new'` |
| `__delitem__(key)` | Delete cookie | `del cookie['session']` |
| `__iter__()` | Iterate over items | `for k, v in cookie:` |
| `__repr__()` | Debug representation | `repr(cookie)` |
| `__str__()` | String conversion | `str(cookie)` |
| `__eq__(other)` | Compare equality | `cookie1 == cookie2` |
| `__bool__()` | Truth value check | `if cookie:` |

**Examples:**
```python
from cyberurl.cookie import Cookie

cookie = Cookie({'session': 'abc', 'theme': 'dark'})

# Length and containment
print(len(cookie))           # 2
print('session' in cookie)   # True
print('missing' in cookie)   # False

# Access and modification
print(cookie['session'])     # 'abc'
cookie['new_key'] = 'value'
del cookie['theme']

# Iteration
for key, value in cookie:
    print(f"{key} = {value}")

# String representation
print(str(cookie))           # 'session=abc; new_key=value'

# Boolean check
if cookie:
    print(f"Has {len(cookie)} cookies")
else:
    print("No cookies")

# Equality comparison
cookie2 = Cookie({'session': 'abc', 'new_key': 'value'})
print(cookie == cookie2)     # True
```

---

## Security Scanner Module

The `URLScanner` class provides comprehensive URL security analysis, performing multiple security checks to determine if a URL is safe or potentially malicious.

**Import:**
```python
from cyberurl.Security import URLScanner
```

---

### Scanner Constructor

```python
URLScanner(url: URL)
```

**Parameters:**
- `url` (URL): The URL object to be analyzed

**Initialized Attributes:**
- `url`: The URL string (stripped of whitespace)
- `url_parse`: Parsed URL components from `urlparse`
- `domain`: Network location part of the URL
- `path`: URL path component
- `query`: Query string parameters
- `fragment`: URL fragment identifier
- `scheme`: URL protocol scheme (without colon)
- `_cache`: Dictionary for caching repeated calculations

**Predefined Data:**
- `SUSPICIOUS_EXTENSIONS`: 30 TLDs commonly associated with malicious activities (`.top`, `.xyz`, `.tk`, `.ml`, `.ga`, `.cf`, `.click`, `.download`, `.stream`, `.work`, `.date`, `.men`, `.loan`, `.win`, `.bid`, `.trade`, `.webcam`, `.science`, `.party`, `.racing`, `.accountant`, `.review`, `.cricket`, `.gq`, `.support`, `.site`, `.tech`, `.online`, `.store`)
- `PHISHING_KEYWORDS`: 37 keywords commonly found in phishing URLs (login, signin, verify, account, secure, update, bank, paypal, amazon, apple, microsoft, google, confirm, validate, authenticate, password, credential, security, alert, warning, suspend, restricted, unusual, activity, identity, 2fa, two-factor, authentication, reset, recover, billing, payment, invoice, statement, transaction, wallet, crypto, blockchain, bitcoin, ethereum)
- `COMMON_PORTS`: 16 standard port numbers (80, 443, 21, 22, 25, 53, 110, 143, 993, 995, 3306, 5432, 6379, 27017, 8080, 8443)
- `SPECIAL_CHARS`: 18 special characters monitored for suspicious patterns (@, -, _, ., /, ?, =, &, %, +, #, ~, !, $, ^, *, (, ))

---

### Security Check Methods

#### Protocol Analysis - `status_protocols() -> Dict[str, Any]`

Analyzes the URL protocol scheme for security assessment.

**Returns:** Dictionary containing:
- `scheme`: The URL protocol scheme
- `is_secure`: `True` if protocol is in SECURE_PROTOCOLS
- `is_conditional`: `True` if protocol is in CONDITIONAL_PROTOCOLS
- `is_dangerous`: `True` if protocol is in DANGEROUS_PROTOCOLS
- `is_unsafe`: `True` if protocol is dangerous, unknown, or empty
- `is_unknown`: `True` if protocol is unrecognized
- `protocol_type`: Classification (WEB, FILE_TRANSFER, EMAIL, etc.)
- `recommended_protocols`: List of secure protocol alternatives
- `security_score`: Numerical score from 0-100
- `status`: Visual indicator with emoji (✅ SECURE, ⚠️ CONDITIONAL, 🚫 DANGEROUS, ❌ UNKNOWN)

**Protocol Categories:**
| Category | Security | Protocols |
|----------|----------|-----------|
| SECURE (✅) | Score: 100 | https, wss, ftps, sftp, ssh, mailto, tel, sms, facetime, skype, whatsapp, itms |
| CONDITIONAL (⚠️) | Score: 50 | http, ws, ftp, git, rsync, blob, filesystem, magnet, rtsp, rtmp, webcal, mms, ed2k |
| DANGEROUS (🚫) | Score: 10 | telnet, gopher, news, nntp, prospero, wais, z39.50 |

#### Domain Extension Analysis - `status_domain_extensions() -> Dict[str, Any]`

Analyzes the domain for suspicious TLDs commonly associated with phishing and malware sites.

**Returns:** Dictionary containing:
- `extensions`: Detailed analysis of each suspicious extension
- `suspicious_found`: List of suspicious extensions found
- `has_suspicious_extension`: `True` if any suspicious extension was detected
- `domain_parts`: Individual parts of the domain
- `is_ip`: `True` if the domain is an IP address
- `domain_length`: Total length of the domain string

#### URL Length Analysis - `status_length() -> Dict[str, Any]`

Analyzes URL length for suspicious patterns.

**Returns:** Dictionary containing:
- `total_length`: Total URL length in characters
- `path_length`: Length of the path component
- `query_length`: Length of the query string
- `domain_length`: Length of the domain
- `is_suspicious`: `True` if URL exceeds 100 characters
- `is_very_suspicious`: `True` if URL exceeds 200 characters
- `is_extreme`: `True` if URL exceeds 300 characters
- `length_score`: Security score based on length (0-100)
- `recommendation`: Text recommendation

**Length Scoring:**
| Length | Score | Status |
|--------|-------|--------|
| ≤50 chars | 100 | Optimal |
| ≤100 chars | 75 | Acceptable |
| ≤150 chars | 50 | Moderate |
| ≤200 chars | 25 | Concerning |
| >200 chars | 0 | Dangerous |

#### Special Characters Analysis - `status_special_chars() -> Dict[str, Any]`

Analyzes special character usage for obfuscation attempts.

**Returns:** Dictionary containing:
- `chars`: Count and existence for each special character
- `total_special_chars`: Total number of special characters
- `special_char_ratio`: Ratio of special chars to total URL length
- `rare_chars`: Non-alphanumeric characters not in the standard list
- `has_rare_chars`: `True` if rare/unusual characters were found
- `is_suspicious`: `True` if special chars exceed 30% of URL

#### IP Address Analysis - `status_ip_address() -> Dict[str, Any]`

Analyzes URL for embedded IP addresses (often used to bypass DNS-based security).

**Returns:** Dictionary containing:
- `has_ip`: `True` if any IP addresses were found
- `ips_found`: List of all IP addresses detected
- `private_ips`: List of private/internal IP addresses
- `public_ips`: List of public IP addresses
- `is_suspicious`: `True` if IP addresses are present
- `ip_count`: Total number of IP addresses found

**Private IP Ranges Checked:**
- 10.0.0.0/8
- 172.16.0.0/12
- 192.168.0.0/16
- 127.0.0.0/8 (loopback)

#### Phishing Keywords Analysis - `status_phishing_keywords() -> Dict[str, Any]`

Analyzes URL for phishing-related keywords.

**Returns:** Dictionary containing:
- `found_keywords`: List of detected phishing keywords
- `keyword_counts`: Frequency of each keyword found
- `total_count`: Total number of keyword matches
- `unique_keywords`: Number of unique keywords found
- `categories`: Keywords grouped by category
- `is_suspicious`: `True` if any keywords were found
- `severity`: Severity level based on keyword count

**Keyword Categories:**
| Category | Keywords |
|----------|----------|
| login_auth | login, signin, verify, authenticate, password, credential, 2fa, two-factor |
| security | security, alert, warning, suspend, restricted, unusual, activity |
| financial | bank, paypal, billing, payment, invoice, transaction, wallet, crypto |
| tech_brands | amazon, apple, microsoft, google |
| account | account, confirm, validate, identity, recover, reset |

**Severity Levels:**
| Keywords | Severity |
|----------|----------|
| ≥5 | CRITICAL |
| ≥3 | HIGH |
| ≥1 | MEDIUM |
| 0 | LOW |

#### Subdomain Analysis - `status_subdomains() -> Dict[str, Any]`

Analyzes subdomain structure for deceptive patterns.

**Returns:** Dictionary containing:
- `subdomain_count`: Number of subdomains detected
- `total_parts`: Total number of domain parts
- `domain_parts`: List of all domain components
- `is_suspicious`: `True` if more than 4 domain parts
- `is_very_suspicious`: `True` if more than 6 domain parts
- `has_www`: `True` if domain starts with 'www'
- `risk_level`: Risk assessment (LOW, MEDIUM, HIGH, CRITICAL)

**Risk Thresholds:**
| Parts | Risk Level |
|-------|------------|
| ≤3 | LOW |
| ≤5 | MEDIUM |
| ≤7 | HIGH |
| >7 | CRITICAL |

#### HTTPS Security Analysis - `status_https() -> Dict[str, Any]`

Analyzes HTTPS usage and security level.

**Returns:** Dictionary containing:
- `uses_https`: `True` if HTTPS protocol is used
- `is_secure`: `True` if connection is encrypted
- `protocol`: The actual protocol in use
- `security_level`: SECURE or INSECURE
- `should_upgrade`: `True` if URL should use HTTPS instead
- `https_score`: 100 for HTTPS, 0 otherwise

#### Port Analysis - `status_port() -> Dict[str, Any]`

Analyzes port number for security implications.

**Returns:** Dictionary containing:
- `port`: The port number (`None` if not specified)
- `is_common`: `True` if port is in common ports list
- `is_suspicious`: `True` if port is uncommon/non-standard
- `is_standard`: `True` if port is 80, 443, 21, or 22
- `port_type`: Typical service for this port
- `risk_level`: LOW if common, HIGH if uncommon, UNKNOWN if no port

#### Query Parameters Analysis - `status_query_params() -> Dict[str, Any]`

Analyzes query parameters for dangerous patterns used in open redirect attacks.

**Returns:** Dictionary containing:
- `has_params`: `True` if query parameters exist
- `param_count`: Number of query parameters
- `params`: List of parameter names
- `dangerous_params`: List of potentially dangerous parameters found
- `has_dangerous_params`: `True` if dangerous parameters were detected
- `is_suspicious`: `True` if dangerous parameters exist
- `encoded_params`: Analysis of encoded parameter patterns

**Dangerous Parameters Monitored:**
redirect, url, return, next, dest, callback, goto, target, forward, external, return_to, continue, success, failure

#### Shortened URL Detection - `status_shortened_url() -> Dict[str, Any]`

Detects if the URL is from a URL shortening service.

**Returns:** Dictionary containing:
- `is_shortened`: `True` if URL is from a shortening service
- `matching_domains`: List of matching shortening service domains
- `is_suspicious`: `True` if URL shortening was detected

**Known Shortening Services (20):**
bit.ly, tinyurl.com, goo.gl, ow.ly, is.gd, buff.ly, adf.ly, shorte.st, t.co, fb.me, cutt.ly, short.link, v.gd, tiny.cc, url.cn, bitly.com, shorturl.at, rb.gy, n9.cl, acortar.link

#### URL Hashing - `status_url_hash() -> Dict[str, Any]`

Generates cryptographic hashes for threat intelligence sharing.

**Returns:** Dictionary containing:
- `md5`: MD5 hash of the URL
- `sha256`: SHA-256 hash of the URL
- `base64`: Base64 encoded URL string

#### Domain Expiry Analysis - `status_expiry() -> Dict[str, Any]`

Simulates domain registration and expiry analysis.

**Returns:** Dictionary containing:
- `registered_date`: Simulated registration date (today)
- `expiry_date`: Simulated expiry date (365 days from now)
- `days_until_expiry`: Days remaining until expiry (365)
- `is_expired`: `False` (simulated)
- `is_soon_expiring`: `False` (simulated)

---

### Overall Risk Calculation

#### `calculate_overall_risk() -> Dict[str, Any]`

Calculates the overall risk score and level by aggregating all security check results.

**Risk Factors and Scores:**
| Factor | Score |
|--------|-------|
| Unsafe protocol | 25 |
| Suspicious domain | 15 |
| IP address detected | 25 |
| Long URL | 10 |
| Phishing keywords | 20 |
| Excessive subdomains | 10 |
| Unusual port | 10 |
| Dangerous parameters | 15 |
| Shortened URL | 15 |
| Excessive special characters | 5 |

**Risk Level Thresholds:**
| Score | Level | Indicator |
|-------|-------|-----------|
| ≥70 | CRITICAL | 🔴 RED |
| ≥50 | HIGH | 🟠 ORANGE |
| ≥30 | MEDIUM | 🟡 YELLOW |
| <30 | LOW | 🟢 GREEN |

**Returns:** Dictionary containing:
- `score`: Total risk score
- `level`: Risk level (CRITICAL, HIGH, MEDIUM, LOW)
- `color`: Visual indicator with emoji
- `factors`: List of identified risk factors
- `details`: Detailed breakdown of each risk factor
- `is_safe`: `True` if risk is MEDIUM or LOW
- `total_checks`: Number of checks performed (10)
- `risky_checks`: Number of failing checks
- `protocol_status`: Protocol security status

---

### Complete Scan

#### `scan_url() -> Dict[str, Any]`

Performs a complete security scan executing all available security checks.

**Returns:** Dictionary containing:
- `timestamp`: ISO format scan timestamp
- `url`: Original scanned URL
- `url_info`: Parsed URL components (scheme, domain, path, query, fragment)
- `PROTOCOLS`: Protocol analysis results
- `DOMAIN_EXTENSIONS`: Domain extension analysis results
- `LENGTH`: URL length analysis results
- `SPECIAL_CHARS`: Special characters analysis results
- `IP_ADDRESS`: IP address analysis results
- `PHISHING_KEYWORDS`: Phishing keywords analysis results
- `SUBDOMAINS`: Subdomain analysis results
- `HTTPS`: HTTPS security analysis results
- `PORT`: Port analysis results
- `QUERY_PARAMS`: Query parameters analysis results
- `SHORTENED_URL`: Shortened URL detection results
- `URL_HASH`: URL hashing and encoding results
- `EXPIRY`: Domain expiry analysis results
- `OVERALL_RISK`: Aggregated risk assessment
- `summary`: Executive summary with recommendations

**Executive Summary:**
- `risk_level`: Overall risk classification
- `risk_score`: Numerical risk score
- `is_safe`: Safety determination
- `key_issues`: Top 5 risk factors identified
- `total_issues`: Total number of risk factors
- `recommendation`: Human-readable safety recommendation

**Recommendations by Risk Level:**
| Level | Recommendation |
|-------|---------------|
| CRITICAL | 🚫 This URL is extremely dangerous. Do not visit under any circumstances! |
| HIGH | ⚠️ This URL is high-risk. Exercise extreme caution. |
| MEDIUM | ⚡ This URL has medium risk. Verify before visiting. |
| LOW | ✅ This URL is relatively safe. However, remain cautious. |

**Examples:**
```python
from cyberurl.URL import URL
from cyberurl.Security import URLScanner

# Safe URL
url = URL("https://github.com")
scanner = URLScanner(url)
result = scanner.scan_url()

print(f"Risk Level: {result['OVERALL_RISK']['level']}")
print(f"Risk Score: {result['OVERALL_RISK']['score']}")
print(f"Is Safe: {result['summary']['is_safe']}")
print(f"Recommendation: {result['summary']['recommendation']}")

# Suspicious URL
url = URL("http://free-money.xyz/secure-login?redirect=evil.com")
scanner = URLScanner(url)
result = scanner.scan_url()

print(f"\nSuspicious URL Analysis:")
print(f"Risk Level: {result['OVERALL_RISK']['level']}")
print(f"Phishing Keywords: {result['PHISHING_KEYWORDS']['found_keywords']}")
print(f"Suspicious TLDs: {result['DOMAIN_EXTENSIONS']['suspicious_found']}")
print(f"Dangerous Params: {result['QUERY_PARAMS']['dangerous_params']}")
print(f"Risk Factors: {result['OVERALL_RISK']['factors']}")

# IP-based URL
url = URL("http://192.168.1.1/admin")
scanner = URLScanner(url)
result = scanner.scan_url()

print(f"\nIP URL Analysis:")
print(f"Has IP: {result['IP_ADDRESS']['has_ip']}")
print(f"IPs Found: {result['IP_ADDRESS']['ips_found']}")
print(f"Private IPs: {result['IP_ADDRESS']['private_ips']}")
print(f"Risk Level: {result['OVERALL_RISK']['level']}")

# Detailed risk breakdown
result = scanner.scan_url()
for detail in result['OVERALL_RISK']['details']:
    print(f"  - {detail['factor']}: Score {detail['score']} ({detail['status']})")
```

---

## Error Handling Module

This module provides a comprehensive set of exception classes for managing HTTP-related errors with accurate, readable, and action-oriented information.

**Import:**
```python
from cyberurl.errors import (
    RedirectError, ClientError, ServerError,
    SSLError, ConnectionError, URLError, HTTPError,
    ContentTooShortError, TimeoutError, RequestError, CookieError,
    raise_http_error, http_error
)
```

---

### RedirectError

Used for HTTP redirect errors (status codes `3xx`).

**Parent Class:** `OSError`

**Attributes:**
| Attribute | Type | Description |
|-----------|------|-------------|
| `code` | `int` | HTTP status code (e.g., 301) |
| `filename` | `str` | Associated filename (if applicable) |
| `message` | `str` | Custom error message (if set) |
| `Redirection` | `dict` | Dictionary with details for all redirect status codes |

**Redirection Dictionary:**
| Code | Name | Description | Solution |
|------|------|-------------|----------|
| 300 | Multiple Choices | Multiple options available | Select from the provided options |
| 301 | Moved Permanently | Permanently moved | Replace with the new address |
| 302 | Found | Found | Temporarily send to another address |
| 303 | See Other | See other | Use GET to retrieve the resource |
| 304 | Not Modified | Not modified | Use cached version |
| 307 | Temporary Redirect | Temporary redirect | Resend the request to the new address |
| 308 | Permanent Redirect | Permanent redirect | Replace with the new address permanently |

**Sample Output (code 301):**
```
[301] Moved Permanently - Permanently moved
Solution: Replace with the new address
```

---

### ClientError

Used for client-side errors (status codes `4xx`).

**Parent Class:** `Exception`

**Attributes:**
| Attribute | Type | Description |
|-----------|------|-------------|
| `code` | `int` | HTTP status code (e.g., 404) |
| `filename` | `str` | Associated filename (if applicable) |
| `message` | `str` | Custom error message (if set) |
| `ClientErrors` | `dict` | Dictionary with details for all client errors |

**Common Client Errors:**
| Code | Name | Solution |
|------|------|----------|
| 400 | Bad Request | Check request syntax and parameters |
| 401 | Unauthorized | Provide valid credentials |
| 403 | Forbidden | Check permissions or authentication |
| 404 | Not Found | Check the resource address |
| 405 | Method Not Allowed | Use the correct HTTP method |
| 408 | Request Timeout | Resend the request |
| 409 | Conflict | Resolve the conflict |
| 410 | Gone | Remove references to this resource |
| 413 | Payload Too Large | Reduce payload size |
| 414 | URI Too Long | Shorten the URI |
| 418 | I'm a Teapot | Don't brew coffee with a teapot |
| 429 | Too Many Requests | Reduce the request rate |
| 451 | Unavailable For Legal Reasons | Comply with legal restrictions |

**Sample Output (code 404):**
```
[404] Not Found - Not found
Solution: Check the resource address
```

---

### ServerError

Used for server-side errors (status codes `5xx`).

**Parent Class:** `Exception`

**Attributes:**
| Attribute | Type | Description |
|-----------|------|-------------|
| `code` | `int` | HTTP status code (e.g., 500) |
| `filename` | `str` | Associated filename (if applicable) |
| `message` | `str` | Custom error message (if set) |
| `ServerErrors` | `dict` | Dictionary with details for all server errors |

**Common Server Errors:**
| Code | Name | Solution |
|------|------|----------|
| 500 | Internal Server Error | Check server logs |
| 501 | Not Implemented | Check server capabilities |
| 502 | Bad Gateway | Check upstream server |
| 503 | Service Unavailable | Try again later |
| 504 | Gateway Timeout | Check upstream server timeout |
| 505 | HTTP Version Not Supported | Use supported HTTP version |

**Sample Output (code 500):**
```
[500] Internal Server Error - Internal server error
Solution: Check server logs
```

---

### SSLError

Used for SSL/TLS certificate-related errors.

**Parent Class:** `Exception`

**Attributes:**
| Attribute | Type | Description |
|-----------|------|-------------|
| `message` | `str` | Custom error message |
| `filename` | `str` | Associated filename |
| `error` | `str` | Error type identifier (e.g., `'CERT_EXPIRED'`) |
| `SSLErrors` | `dict` | Dictionary with SSL error types and solutions |

**SSL Error Types:**
| Error Code | Name | Solution |
|------------|------|----------|
| `CERT_EXPIRED` | Certificate Expired | Renew the SSL certificate |
| `CERT_NOT_YET_VALID` | Certificate Not Yet Valid | Check system time or certificate start date |
| `SELF_SIGNED` | Self-Signed Certificate | Accept it or use a valid certificate |
| `CERT_HOSTNAME_MISMATCH` | Hostname Mismatch | Use correct hostname or fix certificate |
| `CERT_REVOKED` | Certificate Revoked | Obtain a new certificate |
| `SSL_PROTOCOL_ERROR` | SSL Protocol Error | Update SSL/TLS libraries |
| `WRONG_VERSION_NUMBER` | Wrong Version Number | Update SSL/TLS version |
| `UNKNOWN_CA` | Unknown Certificate Authority | Add CA to trusted list |
| `DEEP_ERROR` | Deep Certificate Error | Check certificate chain |

**Sample Output (error `CERT_EXPIRED`):**
```
SSL Error: Certificate Expired - SSL certificate has expired
Solution: Renew the SSL certificate
```

---

### ConnectionError

Used for network connection-related errors.

**Parent Class:** `Exception`

**Attributes:**
| Attribute | Type | Description |
|-----------|------|-------------|
| `message` | `str` | Custom error message |
| `filename` | `str` | Associated filename |
| `url` | `str` | URL that caused the error |
| `error` | `str` | Error type identifier (e.g., `'DNS_FAILED'`) |
| `ConnectionErrors` | `dict` | Dictionary with connection error types and solutions |

**Connection Error Types:**
| Error Code | Name | Solution |
|------------|------|----------|
| `CONNECTION_REFUSED` | Connection Refused | Check if the server is running |
| `CONNECTION_TIMEOUT` | Connection Timeout | Increase timeout or check network |
| `CONNECTION_RESET` | Connection Reset | Retry the connection |
| `DNS_FAILED` | DNS Resolution Failed | Check DNS configuration |
| `NETWORK_UNREACHABLE` | Network Unreachable | Check network connectivity |
| `HOST_UNREACHABLE` | Host Unreachable | Check host availability |
| `ADDRESS_IN_USE` | Address In Use | Use a different port |
| `CONNECTION_ABORTED` | Connection Aborted | Check network stability |

**Sample Output (error `CONNECTION_TIMEOUT`):**
```
Connection Error (https://api.example.com): Connection Timeout - Connection timed out
Solution: Increase timeout or check network
```

---

### URLError

Used for URL parsing, formatting, or structure-related errors.

**Parent Class:** `Exception`

**Attributes:**
| Attribute | Type | Description |
|-----------|------|-------------|
| `message` | `str` | Custom error message |
| `url` | `str` | Problematic URL |
| `error` | `str` | Error type identifier (e.g., `'INVALID_URL'`) |
| `URLErrors` | `dict` | Dictionary with URL error types and solutions |

**URL Error Types:**
| Error Code | Name | Solution |
|------------|------|----------|
| `INVALID_URL` | Invalid URL | Check the URL syntax |
| `UNSUPPORTED_PROTOCOL` | Unsupported Protocol | Use http or https protocol |
| `MALFORMED_URL` | Malformed URL | Correct the URL format |
| `MISSING_SCHEME` | Missing Scheme | Add http:// or https:// |
| `INVALID_PORT` | Invalid Port | Use a valid port number |
| `INVALID_HOST` | Invalid Host | Check the hostname |
| `MISSING_NETLOC` | Missing Netloc | Add hostname |

**Sample Output (error `INVALID_URL`):**
```
URL Error (ftp://example.com): Invalid URL - URL format is invalid
Solution: Check the URL syntax
```

---

### HTTPError

A base and general class for other HTTP protocol errors.

**Parent Class:** `Exception`

**Attributes:**
| Attribute | Type | Description |
|-----------|------|-------------|
| `code` | `int` | HTTP status code (optional) |
| `message` | `str` | Custom error message |
| `url` | `str` | Associated URL (optional) |

**Sample Output:**
```
HTTP Error 418 at https://example.com/teapot
```

---

### ContentTooShortError

Occurs when received content size is less than expected.

**Parent Class:** `Exception`

**Attributes:**
| Attribute | Type | Description |
|-----------|------|-------------|
| `message` | `str` | Custom error message |
| `expected` | `int` | Expected number of bytes |
| `received` | `int` | Received number of bytes |
| `url` | `str` | Resource URL |

**Sample Output:**
```
Content Too Short: Expected 1048576 bytes, but received 524288 bytes from https://example.com/file.zip
```

---

### TimeoutError

Handles timeout-related errors covering various types.

**Parent Class:** `Exception`

**Attributes:**
| Attribute | Type | Description |
|-----------|------|-------------|
| `message` | `str` | Custom error message |
| `url` | `str` | Request URL |
| `timeout` | `float` | Timeout duration in seconds |
| `error` | `str` | Specific error type (e.g., `'CONNECT_TIMEOUT'`) |
| `TimeoutErrors` | `dict` | Dictionary of timeout types and solutions |

**Timeout Error Types:**
| Error Code | Name | Solution |
|------------|------|----------|
| `CONNECT_TIMEOUT` | Connection Timeout | Check network connectivity and increase timeout |
| `READ_TIMEOUT` | Read Timeout | Increase read timeout, check server performance |
| `WRITE_TIMEOUT` | Write Timeout | Increase write timeout or check server capacity |
| `POOL_TIMEOUT` | Pool Timeout | Increase pool size or timeout |
| `CONNECT_TIMEOUT` | Connect Timeout | Check network and server availability |

**Sample Output:**
```
Timeout Error for https://api.example.com (timeout: 10.0s): Read Timeout - Server failed to send data...
Solution: Increase read timeout, check server performance, or retry the request
```

---

### RequestError

Covers general errors related to the request itself.

**Parent Class:** `Exception`

**Attributes:**
| Attribute | Type | Description |
|-----------|------|-------------|
| `message` | `str` | Custom error message |
| `url` | `str` | Request URL |
| `method` | `str` | HTTP method used (GET, POST, ...) |
| `error` | `str` | Specific error type (e.g., `'MAX_RETRIES_EXCEEDED'`) |
| `response` | `object` | Response object if available |
| `RequestErrors` | `dict` | Dictionary of request error types and solutions |

**Request Error Types:**
| Error Code | Name | Solution |
|------------|------|----------|
| `TOO_MANY_REDIRECTS` | Too Many Redirects | Check for redirect loops and increase max redirects |
| `SESSION_EXPIRED` | Session Expired | Re-authenticate and create a new session |
| `MAX_RETRIES_EXCEEDED` | Max Retries Exceeded | Check server availability and network stability |
| `INVALID_HEADER` | Invalid Header | Check header format and values |
| `INVALID_BODY` | Invalid Body | Check request body format |
| `CONTENT_ENCODING_ERROR` | Content Encoding Error | Check Content-Encoding header |
| `CHUNKED_ENCODING_ERROR` | Chunked Encoding Error | Check transfer encoding |

**Sample Output:**
```
Request Error [POST] for https://api.example.com/data: Session Expired - The session or authentication has expired
Solution: Re-authenticate and create a new session
Response status: 401
```

---

### CookieError

Used for managing HTTP cookie-related errors.

**Parent Class:** `Exception`

**Attributes:**
| Attribute | Type | Description |
|-----------|------|-------------|
| `message` | `str` | Custom error message |
| `cookie_name` | `str` | Name of the problematic cookie |
| `url` | `str` | Associated URL |
| `error` | `str` | Specific error type (e.g., `'COOKIE_EXPIRED'`) |
| `CookieErrors` | `dict` | Dictionary of cookie error types and solutions |

**Cookie Error Types:**
| Error Code | Name | Solution |
|------------|------|----------|
| `COOKIE_TOO_LARGE` | Cookie Too Large | Reduce cookie size (max 4096 bytes) or use local storage |
| `COOKIE_EXPIRED` | Cookie Expired | Refresh or obtain a new cookie |
| `INVALID_COOKIE` | Invalid Cookie | Check cookie format and values |
| `SAMESTE_VIOLATION` | SameSite Cookie Violation | Adjust SameSite attribute based on cross-site requirements |
| `COOKIE_DOMAIN_MISMATCH` | Cookie Domain Mismatch | Check cookie domain configuration |
| `COOKIE_PATH_MISMATCH` | Cookie Path Mismatch | Check cookie path configuration |
| `SECURE_COOKIE_ERROR` | Secure Cookie Error | Use HTTPS connection or remove secure flag |
| `COOKIE_EMPTY` | Empty Cookie | No cookies available |
| `COOKIE_NOT_FOUND` | Cookie Not Found | Specific cookie not found |
| `TOO_MANY_COOKIES` | Too Many Cookies | Cookie count exceeds limit (50) |
| `COOKIE_SERIALIZATION_ERROR` | Serialization Error | JSON serialization/deserialization failed |
| `COOKIE_STORE_ERROR` | Store Error | File I/O or network errors |

**Sample Output:**
```
Cookie Error for cookie 'session_id' at https://example.com: SameSite Cookie Violation - Cookie was blocked...
Solution: Adjust SameSite attribute (Strict, Lax, or None) based on cross-site requirements
```

---

### Error Helper Functions

#### `raise_http_error(error_type: str, details: str = None, code: int = None)`

Creates and raises appropriate HTTP exceptions based on a predefined string.

**Parameters:**
- `error_type` (str): Error type (e.g., `'not_found'`, `'timeout'`, `'ssl'`)
- `details` (str, optional): Additional details for the error message
- `code` (int, optional): HTTP status code, if required

**Example:**
```python
from cyberurl.errors import raise_http_error

# Raises ClientError with code 404
raise_http_error('not_found', details='User with ID 123 not found.', code=404)

# Raises TimeoutError with a default message
raise_http_error('read_timeout')
```

#### `http_error(code: int, raise_error: bool = True) -> str | Exception`

Receives an HTTP status code and either returns a description string or raises an exception.

**Parameters:**
- `code` (int): HTTP status code
- `raise_error` (bool, optional): If `True`, raises an exception; if `False`, returns the status string (default: `True`)

**Returns:** Description string if `raise_error=False`, otherwise raises appropriate exception

**Behavior:**
- **3xx**: Raises `RedirectError`
- **4xx**: Raises `ClientError`
- **5xx**: Raises `ServerError`
- **Other codes**: Raises `HTTPError`

**Example:**
```python
from cyberurl.errors import http_error, ServerError

# Get description only
status_text = http_error(404, raise_error=False)
print(status_text)  # 'Not Found'

# Raise an error
try:
    http_error(500, raise_error=True)
except ServerError as e:
    print(e)  # [500] Internal Server Error - Internal server error
                # Solution: Check server logs
```

---

## Constants Module

This module contains all constant definitions used throughout the CyberURL library, organized into logical groups.

**Import:**
```python
from cyberurl.constants import (
    protocols, default_ports, secure_protocols,
    SECURE_PROTOCOLS, CONDITIONAL_PROTOCOLS, DANGEROUS_PROTOCOLS,
    http, http_errors, http_success, http_redirect,
    mime_types, reserved_chars, unsafe_chars,
    http_methods, common_headers,
    default_timeout, connect_timeout, read_timeout, max_redirects
)
```

---

### Constants: Protocols

#### `protocols` (List[str])
Complete list of all 64 supported URL protocols organized by category.

| Category | Protocols |
|----------|-----------|
| **Web Protocols** | `http`, `https`, `ws`, `wss` |
| **File Transfer** | `ftp`, `ftps`, `sftp` |
| **Email** | `mailto`, `smtp`, `smtps`, `imap`, `imaps`, `pop3`, `pop3s` |
| **Remote Access** | `ssh`, `telnet` |
| **Streaming** | `rtsp`, `rtmp` |
| **Data & Storage** | `file`, `data`, `blob` |
| **Database** | `mongodb`, `mysql`, `postgresql`, `redis`, `sqlite` |
| **Legacy** | `gopher`, `news`, `nntp`, `irc`, `ircs`, `xmpp` |
| **Directory & Network** | `ldap`, `ldaps`, `nfs`, `smb`, `cifs` |
| **Package Manager** | `apt`, `snap` |
| **App Store** | `market`, `itms` |
| **P2P & Blockchain** | `magnet`, `torrent`, `bitcoin`, `ethereum` |
| **Browser-specific** | `about`, `chrome`, `edge`, `firefox`, `opera` |
| **Mobile & Deep Link** | `android`, `intent`, `app` |
| **Messaging** | `tg`, `whatsapp`, `viber`, `skype`, `zoommtg`, `teams`, `slack`, `discord` |
| **Version Control** | `git`, `svn`, `rsync` |
| **Content & Feed** | `feed`, `rss`, `atom`, `podcast` |
| **Media** | `steam`, `spotify`, `apple-music`, `youtube` |

#### `default_ports` (Dict[str, int | None])
Maps protocol names to their standard port numbers.

| Protocol | Port | Protocol | Port | Protocol | Port |
|----------|------|----------|------|----------|------|
| `http` | 80 | `https` | 443 | `ftp` | 21 |
| `ftps` | 990 | `sftp` | 22 | `ssh` | 22 |
| `telnet` | 23 | `smtp` | 25 | `smtps` | 465 |
| `imap` | 143 | `imaps` | 993 | `pop3` | 110 |
| `pop3s` | 995 | `ws` | 80 | `wss` | 443 |
| `rtsp` | 554 | `rtmp` | 1935 | `mongodb` | 27017 |
| `mysql` | 3306 | `postgresql` | 5432 | `redis` | 6379 |
| `ldap` | 389 | `ldaps` | 636 | `nfs` | 2049 |
| `smb` | 445 | `irc` | 194 | `ircs` | 6697 |
| `xmpp` | 5222 | `git` | 9418 | `svn` | 3690 |
| `rsync` | 873 | `gopher` | 70 | `nntp` | 119 |
| `dict` | 2628 | `sqlite` | None | | |

#### Protocol Security Classification

| Classification | Count | Protocols | Emoji |
|----------------|-------|-----------|-------|
| `SECURE_PROTOCOLS` | 12 | https, wss, ftps, sftp, ssh, mailto, tel, sms, facetime, skype, whatsapp, itms | ✅ |
| `CONDITIONAL_PROTOCOLS` | 13 | http, ws, ftp, git, rsync, blob, filesystem, magnet, rtsp, rtmp, webcal, mms, ed2k | ⚠️ |
| `DANGEROUS_PROTOCOLS` | 8 | telnet, gopher, news, nntp, prospero, wais, z39.50 | 🚫 |

#### `secure_protocols` (List[str])
11 protocols considered secure: `https, wss, ftps, smtps, imaps, pop3s, ircs, ldaps, davs, ssh, sftp`

---

### Constants: HTTP Status Codes

#### `http` (Dict[int, str])
Complete HTTP status codes dictionary with 61 codes.

| Range | Category | Count |
|-------|----------|-------|
| 1xx | Informational | 4 codes |
| 2xx | Successful | 10 codes |
| 3xx | Redirection | 9 codes |
| 4xx | Client Error | 27 codes |
| 5xx | Server Error | 11 codes |

#### `http_success` (Dict[int, str])
10 success codes (2xx).

#### `http_redirect` (Dict[int, str])
9 redirect codes (3xx).

#### `http_errors` (Dict[int, str])
38 error codes (4xx + 5xx).

---

### Constants: MIME Types

#### `mime_types` (Dict[str, str])
54 MIME types mapped by file extension.

| Category | Extensions |
|----------|------------|
| **Text** | txt, html, htm, css, csv, xml, js, json |
| **Images** | png, jpg, jpeg, gif, svg, ico, webp, bmp, tiff |
| **Audio** | mp3, wav, ogg, flac, aac, m4a |
| **Video** | mp4, webm, avi, mov, mkv, wmv, flv |
| **Documents** | pdf, doc, docx, xls, xlsx, ppt, pptx |
| **Archives** | zip, rar, tar, gz, 7z |
| **Applications** | exe, apk, bin, iso |
| **Web Fonts** | woff, woff2, ttf, eot |
| **WebAssembly** | wasm |

---

### Constants: Character Sets

| Constant | Description |
|----------|-------------|
| `reserved_chars` | Characters with special meaning: `!*'();:@&=+$,/?#[]` |
| `unreserved_chars` | Always allowed characters: `A-Za-z0-9-_.~` |
| `unsafe_chars` | Should be percent-encoded: `"<>%{}|\^~[]` |

---

### Constants: Request Methods & Headers

#### `http_methods` (List[str])
9 standard HTTP methods: `GET, HEAD, POST, PUT, DELETE, CONNECT, OPTIONS, TRACE, PATCH`

#### `common_headers` (Dict[str, str])

| Header | Default Value |
|--------|---------------|
| `user_agent` | `CyberURL/1.0` |
| `accept` | `text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8` |
| `accept_language` | `en-US,en;q=0.5` |
| `accept_encoding` | `gzip, deflate, br` |
| `connection` | `keep-alive` |
| `cache_control` | `max-age=0` |

---

### Constants: Timeout Defaults

| Constant | Value | Description |
|----------|-------|-------------|
| `default_timeout` | 30s | Default request timeout |
| `connect_timeout` | 10s | Connection establishment timeout |
| `read_timeout` | 30s | Read timeout for response data |
| `max_redirects` | 10 | Maximum redirects to follow |

**Example:**
```python
from cyberurl.constants import (
    protocols, default_ports, SECURE_PROTOCOLS,
    http, http_errors, mime_types,
    common_headers, default_timeout
)

# Check protocol support
if "https" in protocols:
    port = default_ports.get("https", 443)

# Protocol security
if "https" in SECURE_PROTOCOLS:
    print("HTTPS is secure")

# Status descriptions
print(http.get(200))  # "OK"
print(http.get(404))  # "Not Found"

# MIME types
mime = mime_types.get("json", "application/octet-stream")
print(mime)  # "application/json"

# Default headers
headers = common_headers.copy()
print(headers["user_agent"])  # "CyberURL/1.0"
```

---

## Helper Functions Module

The helper functions module provides convenient wrapper functions for common operations without directly instantiating the underlying classes.

**Import:**
```python
from cyberurl.utile import (
    get_url_info, get_url_stats, compare_domains,
    get, get2, cookie_url, url_scanner, get_cookies_from_url
)
```

---

### URL Information & Statistics

#### `get_url_info(url: str, key: Optional[str] = None) -> Dict[str, Any] | Any`

Gets comprehensive information about a URL.

**Parameters:**
- `url` (str): The URL to analyze
- `key` (str, optional): Specific key to extract from the info dictionary

**Returns:** `Dict[str, Any] | Any` - Full info dictionary or specific value

**Return Dictionary Keys:**
| Key | Type | Description |
|-----|------|-------------|
| `url` | str | Normalized URL |
| `address` | str | URL without scheme |
| `protocol` | str | Protocol scheme |
| `scheme` | str | URL scheme |
| `netloc` | str | Network location |
| `path` | str | URL path |
| `params` | str | URL parameters |
| `query` | str | Query string |
| `fragment` | str | Fragment identifier |
| `tld` | str | Top-Level Domain |
| `path_parts` | list | Non-empty path components |
| `extension` | str | File extension |
| `base_url` | str | Base URL (scheme + netloc) |
| `components` | dict | All URL components |
| `is_www` | bool | Contains 'www' |
| `is_valid` | bool | Has scheme and netloc |
| `is_secure` | bool | Uses secure protocol |
| `validate_url` | dict | Full validation results |

#### `get_url_stats(url: str) -> Dict[str, Any]`

Retrieves statistical information from a URL.

**Parameters:**
- `url` (str): The URL string to analyze

**Returns:** `Dict[str, Any]` - URL statistics

**Return Dictionary Keys:**
| Key | Type | Description |
|-----|------|-------------|
| `length` | int | Total URL length |
| `path_depth` | int | Number of non-empty path segments |
| `params_count` | int | Number of query parameters |
| `is_secure` | bool | Uses HTTPS/WSS/FTPS |
| `is_valid` | bool | Has scheme and netloc |
| `is_www` | bool | Contains 'www' |
| `has_fragment` | bool | Has fragment/anchor |
| `has_protocol` | bool | Has scheme/protocol |
| `has_domain` | bool | Has network location |
| `has_path` | bool | Has non-empty path |
| `has_query` | bool | Has query parameters |
| `tld` | str | Top-Level Domain |
| `extension` | str | File extension |

**Examples:**
```python
from cyberurl.utile import get_url_info, get_url_stats

# Get comprehensive URL info
info = get_url_info("https://blog.example.com/posts/2024?tag=tech")
print(f"Protocol: {info['protocol']}")      # 'https'
print(f"TLD: {info['tld']}")                # 'com'
print(f"Is secure: {info['is_secure']}")    # True

# Extract specific value
tld = get_url_info("https://example.co.uk", "tld")
print(tld)  # 'uk'

# Get URL statistics
stats = get_url_stats("https://api.example.com/v1/users?page=1&limit=50&sort=name")
print(f"URL Length: {stats['length']}")         # URL length in chars
print(f"Path Depth: {stats['path_depth']}")     # Number of path segments
print(f"Query Params: {stats['params_count']}") # Number of query params
print(f"Has Fragment: {stats['has_fragment']}")
print(f"Extension: {stats['extension']}")
```

---

### Domain Comparison

#### `compare_domains(url1: str, url2: str) -> Dict[str, Any]`

Compares two URLs and returns comprehensive domain information.

**Parameters:**
- `url1` (str): First URL to compare
- `url2` (str): Second URL to compare

**Returns:** `Dict[str, Any]` - Domain comparison results

**Return Dictionary Keys:**
| Key | Type | Description |
|-----|------|-------------|
| `are_same` | bool | Whether both URLs share the same main domain |
| `domain1` | str | Main domain from first URL |
| `domain2` | str | Main domain from second URL |
| `relationship` | str | `'same'` or `'different'` |
| `details` | dict | Additional info (when domains match) |

**Details (when domains match):**
| Key | Type | Description |
|-----|------|-------------|
| `is_subdomain` | bool | Whether either URL is a subdomain |
| `subdomain_parts_1` | list | Subdomain parts from first URL |
| `subdomain_parts_2` | list | Subdomain parts from second URL |
| `main_domain` | str | The common main domain |

**Examples:**
```python
from cyberurl.utile import compare_domains

# Same domain with subdomain
result = compare_domains("https://blog.example.com", "https://example.com")
# {
#     'are_same': True,
#     'domain1': 'example.com',
#     'domain2': 'example.com',
#     'relationship': 'same',
#     'details': {
#         'is_subdomain': True,
#         'subdomain_parts_1': ['blog'],
#         'subdomain_parts_2': [],
#         'main_domain': 'example.com'
#     }
# }

# Different domains
result = compare_domains("https://google.com", "https://bing.com")
print(result['are_same'])       # False
print(result['relationship'])   # 'different'

# Subdomain comparison
result = compare_domains("https://news.bbc.co.uk", "https://www.bbc.co.uk")
print(result['are_same'])                                # True
print(result['details']['main_domain'])                  # 'bbc.co.uk'
print(result['details']['subdomain_parts_1'])            # ['news']
print(result['details']['subdomain_parts_2'])            # ['www']
```

---

### Helper: HTTP Requests

#### `get(url: str, *args, **kwargs) -> Union[requests.Response, Any]`

Sends a GET request with automatic retry logic.

**Parameters:**
- `url` (str): The URL to send the request to
- `*args`: Additional positional arguments passed to `fetch_url()`
- `**kwargs`: Additional keyword arguments (timeout, headers, allow_redirects, stream)

**Returns:** Response object

**Raises:** `URLError`, `TimeoutError`, `ConnectionError`, `ClientError`, `ServerError`

#### `get2(url: str, *args, **kwargs) -> Union[requests.Response, Any]`

Sends a customizable HTTP request with support for different methods.

**Parameters:**
- `url` (str): The URL to send the request to
- `*args`: Additional positional arguments passed to `execute_request()`
- `**kwargs`: Additional keyword arguments (method, headers, proxies, auth, data, json_data, timeout, stream, allow_redirects)

**Returns:** Response object

**Raises:** `URLError`, `TimeoutError`, `ConnectionError`, `ClientError`, `ServerError`, `ValueError`

**Examples:**
```python
from cyberurl.utile import get, get2

# Simple GET request
response = get("https://api.github.com/users/octocat")
print(response.status_code)  # 200

# GET with custom headers and timeout
response = get(
    "https://api.example.com/data",
    headers={'Authorization': 'Bearer token'},
    timeout=10
)

# POST request with JSON data
response = get2(
    "https://httpbin.org/post",
    method="POST",
    json_data={"name": "John", "email": "john@example.com"}
)
print(response.status_code)  # 200

# PUT request with authentication
response = get2(
    "https://httpbin.org/put",
    method="PUT",
    auth=("username", "password"),
    data={"key": "updated_value"}
)

# DELETE request
response = get2(
    "https://httpbin.org/delete",
    method="DELETE"
)
```

---

### Helper: Cookie Handling

#### `cookie_url(value) -> Cookie`

Creates a Cookie object from various input types.

**Parameters:**
- `value`: Input data (URL string, Cookie, Response, dict, cookie string, list)

**Returns:** `Cookie` - A Cookie instance

**Raises:** `TypeError` - If input type is not supported

#### `get_cookies_from_url(url: str) -> dict`

Extracts cookies from a URL by making a request.

**Parameters:**
- `url` (str): The URL to fetch cookies from

**Returns:** `dict` - Dictionary of cookies

**Examples:**
```python
from cyberurl.utile import cookie_url, get_cookies_from_url

# From URL
cookies = cookie_url("https://example.com")

# From string
cookies = cookie_url("session=abc123; theme=dark")

# From dictionary
cookies = cookie_url({"session": "abc123", "theme": "dark"})

# Access cookies
print(cookies.get("session"))      # 'abc123'
print(cookies.to_string())         # 'session=abc123; theme=dark'

# Get cookies as dictionary
cookie_dict = get_cookies_from_url("https://httpbin.org/cookies")
print(cookie_dict)  # {'session': 'abc123', ...}
```

---

### Helper: Security Scanning

#### `url_scanner(url: str) -> dict`

Performs a comprehensive security scan on a URL.

**Parameters:**
- `url` (str): The URL to scan for security threats

**Returns:** `dict` - Complete security scan results with all 14 checks

**Risk Levels:**
| Level | Score | Indicator |
|-------|-------|-----------|
| LOW | <30 | 🟢 GREEN - Safe |
| MEDIUM | 30-49 | 🟡 YELLOW - Verify |
| HIGH | 50-69 | 🟠 ORANGE - Caution |
| CRITICAL | ≥70 | 🔴 RED - Dangerous |

**Examples:**
```python
from cyberurl.utile import url_scanner

# Safe URL
result = url_scanner("https://github.com")
print(f"Risk Level: {result['OVERALL_RISK']['level']}")    # 'LOW'
print(f"Risk Score: {result['OVERALL_RISK']['score']}")    # e.g., 5
print(f"Is Safe: {result['summary']['is_safe']}")          # True

# Suspicious URL
result = url_scanner("http://free-money.xyz/secure-login?redirect=evil.com")
print(f"\nSuspicious URL Analysis:")
print(f"Risk Level: {result['OVERALL_RISK']['level']}")    # 'HIGH'
print(f"Phishing Keywords: {result['PHISHING_KEYWORDS']['found_keywords']}")
print(f"Suspicious TLDs: {result['DOMAIN_EXTENSIONS']['suspicious_found']}")
print(f"Dangerous Params: {result['QUERY_PARAMS']['dangerous_params']}")

# IP-based URL
result = url_scanner("http://192.168.1.1/admin")
print(f"Has IP: {result['IP_ADDRESS']['has_ip']}")         # True
print(f"Private IPs: {result['IP_ADDRESS']['private_ips']}") # ['192.168.1.1']

# Detailed risk breakdown
for detail in result['OVERALL_RISK']['details']:
    print(f"  - {detail['factor']}: Score {detail['score']} ({detail['status']})")
```

---

## Complete Usage Example

```python
from cyberurl.URL import URL
from cyberurl.request import Request
from cyberurl.cookie import Cookie
from cyberurl.Security import URLScanner
from cyberurl.utile import get_url_info, get_url_stats, compare_domains, get, get2, cookie_url, url_scanner

# 1. Create and analyze a URL
url = URL("https://api.example.com/v1/users?page=1&limit=50")

# Get URL info and stats
info = get_url_info(url.url)
stats = get_url_stats(url.url)

print(f"Protocol: {info['protocol']}")
print(f"TLD: {info['tld']}")
print(f"Path Depth: {stats['path_depth']}")

# 2. Make HTTP requests
response = get("https://api.github.com/users/octocat")

# POST with JSON
response = get2(
    "https://httpbin.org/post",
    method="POST",
    json_data={"name": "Test", "value": 123}
)

# 3. Advanced request handling
handler = Request(URL("https://api.github.com/users/octocat"), max_retries=3)
response = handler.fetch_url(timeout=30)

print(f"Status: {handler.status_code}")
print(f"Response time: {handler.response_time:.2f}s")

# Check rate limits
rate_info = handler.get_rate_limit_info()
if rate_info:
    print(f"Remaining: {rate_info.get('remaining')}")

# 4. Cookie handling
cookies = Cookie("session=abc123; theme=dark")
cookies.set("lang", "en")

# Save and load
cookies.to_file("session.json")
loaded = Cookie.from_file("session.json")

# Merge cookies
merged = Cookie.merge(
    Cookie({"a": "1"}),
    Cookie({"b": "2"}),
    {"c": "3"}
)
print(merged.to_string())  # 'a=1; b=2; c=3'

# 5. Security scanning
url = URL("https://example.com/login")
scanner = URLScanner(url)
result = scanner.scan_url()

print(f"\nSecurity Scan Results:")
print(f"Risk Level: {result['OVERALL_RISK']['level']}")
print(f"Risk Score: {result['OVERALL_RISK']['score']}")
print(f"HTTPS Secure: {result['HTTPS']['is_secure']}")
print(f"Summary: {result['summary']['recommendation']}")

# Or use the helper function
result = url_scanner("https://example.com")

# 6. Domain comparison
comparison = compare_domains(
    "https://api.staging.example.com",
    "https://www.example.com"
)
if comparison['are_same']:
    print(f"Same domain: {comparison['details']['main_domain']}")

# 7. Context manager for Request
with Request(URL("https://api.example.com")) as req:
    response = req.fetch_url()
    print(req.status_code)

# 8. URL manipulation with operators
url = URL("https://api.example.com")
new_url = url / "v1" / "users"
print(new_url)  # https://api.example.com/v1/users
```