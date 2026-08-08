# 🌐 CyberURL

**Advanced URL Handling & Security Library**

[![Python Version](https://img.shields.io/badge/python-3.8+-blue.svg)](https://python.org)
[![License](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Status](https://img.shields.io/badge/status-stable-brightgreen.svg)]()

> **CyberURL** is a comprehensive Python library for parsing, manipulating, validating, and securing URLs with advanced HTTP request capabilities, cookie management, and threat intelligence features.

---

## 📋 Table of Contents

- [✨ Features](#-features)
- [📦 Installation](#-installation)
- [🚀 Quick Start](#-quick-start)
- [📚 Core Modules](#-core-modules)
  - [URL Class](#url-class)
  - [URLScanner](#urlscanner)
  - [Cookie Manager](#cookie-manager)
  - [Request Handler](#request-handler)
- [🛡️ Security Features](#️-security-features)
- [📖 API Reference](#-api-reference)
- [🔧 Advanced Usage](#-advanced-usage)
- [⚠️ Error Handling](#️-error-handling)
- [📝 Examples](#-examples)
- [🤝 Contributing](#-contributing)
- [📄 License](#-license)

---

## ✨ Features

### 🎯 **Core Capabilities**
- **Complete URL Parsing** - Extract and manipulate all URL components
- **Path Manipulation** - Append, remove, replace, and pop path segments
- **Domain Analysis** - Extract TLD, main domain, and subdomain information
- **URL Normalization** - Clean and standardize URL formats
- **Protocol Validation** - Support for 80+ protocols with security classification

### 🛡️ **Security & Threat Intelligence**
- **14 Security Checks** - Comprehensive URL risk assessment
- **Phishing Detection** - Identify suspicious keywords and patterns
- **Domain Reputation** - Detect suspicious TLDs and IP addresses
- **Protocol Security** - Classify protocols as secure, conditional, or dangerous
- **Risk Scoring** - Weighted risk calculation with threat levels (LOW → CRITICAL)
- **Real-time Scanning** - On-demand security analysis with caching

### 🌐 **HTTP Capabilities**
- **Request Handling** - GET, POST, PUT, DELETE, PATCH, HEAD, OPTIONS
- **Automatic Retries** - Exponential backoff with configurable retry logic
- **Session Management** - Persistent connections with cookie support
- **Rate Limiting** - Detect and handle API rate limits
- **Timeout Control** - Configurable connection and read timeouts

### 🍪 **Cookie Management**
- **Multi-format Support** - Parse cookies from URLs, strings, dicts, lists, responses
- **Validation** - RFC 6265 compliant cookie validation
- **File I/O** - Save and load cookies from JSON files
- **Session Integration** - Seamless integration with requests sessions
- **Merge & Manipulate** - Combine, update, and manage cookie collections

---

## 📦 Installation

### Using pip
```bash
pip install cyberurl
```

### From source
```bash
git clone https://github.com/hosssein193m-ai/CyberURL.git
cd cyberurl
pip install -e .
```

### Dependencies
- Python 3.8+
- `requests` (optional, for advanced HTTP features)

---

## 🚀 Quick Start

### Basic URL Handling
```python
from cyberurl import URL, url

# Create a URL object
u = URL("https://www.example.com/blog/post/1?page=2#comments")

# Extract components
print(u.get_protocol())        # 'https'
print(u.get_main_domain())     # 'example.com'
print(u.get_tld())             # 'com'
print(u.path_url2())           # ['blog', 'post', '1']
print(u.get_extension())       # ''

# Manipulate paths
new_url = u / 'edit' / 'save'
print(new_url)                 # 'https://example.com/blog/post/1/edit/save'
```

### Security Scanning
```python
from cyberurl import url, url_scanner

# Quick security check
u = url("https://example.com")
result = u.scan_url()
print(result['OVERALL_RISK']['level'])  # 'LOW'
print(result['summary']['is_safe'])     # True

# Extended URL with built-in scanning
u = url("http://suspicious.top/login")
print(u.is_malicious())                 # True
print(u.get_risk_factors())             # ['Suspicious domain', 'Phishing keywords']
```

### HTTP Requests
```python
from cyberurl import get, get2

# Simple GET request
response = get("https://api.github.com/users/octocat")
print(response.status_code)             # 200
print(response.json()['login'])         # 'octocat'

# Advanced request with authentication
response = get2(
    "https://api.example.com/users",
    method="POST",
    json_data={"name": "John", "email": "john@example.com"},
    headers={"Authorization": "Bearer token123"},
    timeout=10
)
print(response.status_code)             # 201
```

### Cookie Management
```python
from cyberurl import cookie_url, Cookie

# Parse cookies from string
cookies = cookie_url("session=abc123; theme=dark; lang=en")
print(cookies.get("session"))           # 'abc123'
print(cookies.to_string())              # 'session=abc123; theme=dark; lang=en'

# Load cookies from URL
cookies = cookie_url("https://example.com")
print(cookies.to_dict())                # {'session': 'xyz', 'user': 'john'}

# Merge multiple cookie sources
c1 = Cookie({"session": "abc"})
c2 = Cookie({"theme": "dark"})
merged = Cookie.merge(c1, c2, {"lang": "en"})
print(merged.cookies)                   # {'session': 'abc', 'theme': 'dark', 'lang': 'en'}
```

---

## 📚 Core Modules

### URL Class
The foundational class for all URL operations.

```python
from cyberurl import URL

u = URL("https://example.com:8080/path/to/file?q=1&sort=asc#section")

# Component extraction
print(u.get_components())               # Dictionary of all components
print(u.address())                      # 'example.com:8080/path/to/file?q=1&sort=asc#section'
print(u.get_base_url())                 # 'https://example.com:8080/'

# Path operations
u.append("new")                         # Add path segment
u.remove("to")                          # Remove specific segment
u.replace("file", "document")           # Replace segment
u.pop(2)                                # Remove by index
u.remove_last_path()                    # Remove last segment

# Validation
print(u.is_valid())                     # True
print(u.is_secure())                    # True
print(u.validate_url())                 # Comprehensive validation dict

# Normalization
print(u.normalize())                    # Lowercase netloc, remove trailing slash
```

### URLScanner
Advanced security analysis with 14 comprehensive checks.

```python
from cyberurl import URLScanner, url

# Create scanner
scanner = URLScanner("https://example.com")
results = scanner.scan_url()

# Access specific checks
print(results['PROTOCOLS'])             # Protocol security analysis
print(results['PHISHING_KEYWORDS'])     # Detected phishing terms
print(results['IP_ADDRESS'])            # IP address detection
print(results['OVERALL_RISK'])          # Final risk assessment

# Using the extended url class
u = url("https://example.com")
print(u.quick_check())                  # Fast security overview
print(u.get_security_summary())         # Comprehensive summary
print(u.is_malicious())                 # Boolean threat assessment
```

### Cookie Manager
Comprehensive cookie handling with RFC compliance.

```python
from cyberurl import Cookie

# Create from various sources
cookie = Cookie("session=abc; theme=dark")
cookie = Cookie({"user": "john", "pref": "en"})
cookie = Cookie([("a", "1"), ("b", "2")])

# Manipulate cookies
cookie.set("new_key", "value")
cookie.remove("old_key")
cookie.update({"extra": "data"})

# Validation
cookie.validate(max_size=4096, max_count=50)

# Serialization
print(cookie.to_string())               # 'session=abc; theme=dark'
print(cookie.to_json())                 # '{"session": "abc", "theme": "dark"}'

# File operations
cookie.to_file("cookies.json")
loaded = Cookie.from_file("cookies.json")
```

### Request Handler
Advanced HTTP client with retry logic and session management.

```python
from cyberurl import Request, URL

# Create request handler
req = Request(URL("https://api.example.com"), max_retries=3)

# GET request with retries
response = req.fetch_url(timeout=30)

# Custom request
response = req.execute_request(
    method="POST",
    json_data={"key": "value"},
    headers={"X-Custom": "header"}
)

# Session management
with req.session_manager(headers={"User-Agent": "CyberURL/1.0"}) as session:
    response = session.get("https://api.example.com/data")

# Rate limit handling
print(req.get_rate_limit_info())        # {'remaining': 95, 'limit': 100}
print(req.is_rate_limited())            # False
```

---

## 🛡️ Security Features

### 14 Security Checks Performed

| # | Check | Description | Risk Weight |
|---|-------|-------------|-------------|
| 1 | **Protocol Analysis** | Secure vs dangerous protocols | 25 |
| 2 | **Domain Extensions** | Suspicious TLD detection | 15 |
| 3 | **IP Address Detection** | Public/private IP identification | 25 |
| 4 | **URL Length** | Abnormal length detection | 10 |
| 5 | **Phishing Keywords** | 40+ suspicious keywords | 20 |
| 6 | **Subdomain Analysis** | Excessive subdomain detection | 10 |
| 7 | **Port Analysis** | Non-standard port detection | 10 |
| 8 | **Query Parameters** | Dangerous parameter detection | 15 |
| 9 | **Shortened URL** | URL shortening service detection | 15 |
| 10 | **Special Characters** | Excessive special character usage | 5 |
| 11 | **HTTPS Security** | SSL/TLS usage verification | N/A |
| 12 | **URL Hashing** | MD5, SHA256, Base64 generation | N/A |
| 13 | **Domain Expiry** | Domain age simulation | N/A |
| 14 | **Encoding Analysis** | Suspicious encoding patterns | 5 |

### Risk Levels

| Level | Score Range | Indicator | Action Required |
|-------|-------------|-----------|-----------------|
| **LOW** | 0-29 | 🟢 GREEN | Safe to visit |
| **MEDIUM** | 30-49 | 🟡 YELLOW | Verify before visiting |
| **HIGH** | 50-69 | 🟠 ORANGE | Exercise extreme caution |
| **CRITICAL** | 70+ | 🔴 RED | Do not visit |

### Security Protocol Classification

```python
SECURE_PROTOCOLS = {
    'https', 'wss', 'ftps', 'sftp', 'ssh', 'mailto', 
    'tel', 'sms', 'facetime', 'skype', 'whatsapp', 'itms'
}

CONDITIONAL_PROTOCOLS = {
    'http', 'ws', 'ftp', 'git', 'rsync', 'blob', 
    'magnet', 'rtsp', 'rtmp', 'webcal'
}

DANGEROUS_PROTOCOLS = {
    'telnet', 'gopher', 'news', 'nntp', 
    'prospero', 'wais', 'z39.50'
}
```

---

## 📖 API Reference

### URL Class

| Method | Description | Returns |
|--------|-------------|---------|
| `get_protocol()` | Extract protocol scheme | `str` |
| `get_tld()` | Extract top-level domain | `str` |
| `get_main_domain()` | Extract main domain (second-level + TLD) | `str` |
| `get_components(output)` | Get all URL components | `dict/list/tuple` |
| `path_url()` | Get path components | `list[str]` |
| `path_url2()` | Get non-empty path components | `list[str]` |
| `get_extension()` | Extract file extension | `str` |
| `get_base_url()` | Get scheme + netloc | `str` |
| `append(text)` | Append path segment | `str` |
| `join(*args)` | Join multiple path segments | `str` |
| `remove(value, update)` | Remove path segment | `str` |
| `replace(old, new, update)` | Replace path segment | `str` |
| `pop(index, update)` | Remove segment by index | `str` |
| `normalize()` | Normalize URL | `str` |
| `is_valid()` | Validate URL structure | `bool` |
| `is_secure()` | Check HTTPS/WSS/FTPS | `bool` |
| `validate_url()` | Comprehensive validation | `dict` |

### URLScanner Class

| Method | Description | Returns |
|--------|-------------|---------|
| `scan_url()` | Perform complete security scan | `dict` |
| `calculate_overall_risk()` | Calculate risk score | `dict` |
| `status_protocols()` | Protocol security analysis | `dict` |
| `status_domain_extensions()` | TLD analysis | `dict` |
| `status_phishing_keywords()` | Keyword detection | `dict` |
| `status_ip_address()` | IP detection | `dict` |
| `quick_check()` | Fast security assessment | `dict` |

### Cookie Class

| Method | Description | Returns |
|--------|-------------|---------|
| `validate(max_size, max_count)` | Validate cookies | `Cookie` |
| `get(key, default)` | Get cookie value | `str/None` |
| `set(key, value)` | Set cookie | `Cookie` |
| `remove(key)` | Remove cookie | `Cookie` |
| `clear()` | Clear all cookies | `Cookie` |
| `update(other)` | Merge cookies | `Cookie` |
| `to_string()` | Format as header string | `str` |
| `to_dict()` | Convert to dict | `dict` |
| `to_json()` | Convert to JSON | `str` |
| `to_file(path)` | Save to file | `None` |
| `from_file(path)` | Load from file | `Cookie` |
| `merge(*cookies)` | Merge multiple sources | `Cookie` |

### Request Class

| Method | Description | Returns |
|--------|-------------|---------|
| `fetch_url()` | GET request with retries | `Response` |
| `execute_request()` | Custom HTTP request | `Response` |
| `session_manager()` | Session context manager | `Session` |
| `get_rate_limit_info()` | Get rate limit data | `dict` |
| `is_success()` | Check request success | `bool` |
| `is_rate_limited()` | Check rate limiting | `bool` |
| `get_response_info()` | Complete response info | `dict` |

---

## 🔧 Advanced Usage

### Custom Retry Configuration
```python
from cyberurl import Request, URL

req = Request(
    URL("https://api.example.com"),
    max_retries=5,
    backoff_factor=1.0  # Exponential backoff: 1s, 2s, 4s, 8s, 16s
)

response = req.fetch_url(timeout=60)
```

### Security Scanning with Custom Rules
```python
from cyberurl import url

u = url("https://example.com")

# Full scan with caching
results = u.full_scan()
print(results['url_info']['main_domain'])

# Quick check for high-volume processing
quick = u.quick_check()
if quick['risk_level'] in ['HIGH', 'CRITICAL']:
    print(f"Blocking URL: {u.url}")
```

### Cookie Session Management
```python
from cyberurl import Cookie, Request, URL

# Load cookies from file
cookies = Cookie.from_file("session.json")

# Create request with session
req = Request(URL("https://api.example.com"))

# Use session with cookies
with req.session_manager(cookies=cookies) as session:
    # All requests in this session will use the cookies
    response = session.get("https://api.example.com/user/profile")
    response = session.post("https://api.example.com/user/update", json={"name": "John"})
```

### Advanced URL Manipulation
```python
from cyberurl import URL

u = URL("https://example.com/api/v1/users/123")

# Chain operations
u = (u / 'posts' / '456' / 'comments')  # Append paths
print(u)  # https://example.com/api/v1/users/123/posts/456/comments

# Remove specific segments
u = u.remove('v1', update=True)
print(u)  # https://example.com/api/users/123/posts/456/comments

# Replace segments
u = u.replace('123', '789', update=True)
print(u)  # https://example.com/api/users/789/posts/456/comments
```

### Batch URL Processing with Security
```python
from cyberurl import url_scanner
from concurrent.futures import ThreadPoolExecutor

urls = [
    "https://example1.com",
    "https://example2.com",
    "https://suspicious.top/login"
]

def scan_url(url):
    result = url_scanner(url)
    return {
        'url': url,
        'risk': result['OVERALL_RISK']['level'],
        'is_safe': result['OVERALL_RISK']['is_safe']
    }

with ThreadPoolExecutor(max_workers=10) as executor:
    results = list(executor.map(scan_url, urls))

for result in results:
    print(f"{result['url']}: {result['risk']} - {'✅ Safe' if result['is_safe'] else '🚫 Dangerous'}")
```

---

## ⚠️ Error Handling

CyberURL provides comprehensive exception classes for all error scenarios:

```python
from cyberurl import (
    RedirectError,      # HTTP 3xx redirect errors
    ClientError,        # HTTP 4xx client errors
    ServerError,        # HTTP 5xx server errors
    SSLError,           # SSL/TLS errors
    ConnectionError,    # Network connection errors
    URLError,           # URL parsing errors
    HTTPError,          # General HTTP errors
    TimeoutError,       # Request timeout errors
    RequestError,       # General request errors
    CookieError         # Cookie-related errors
)

try:
    response = get("https://api.example.com/data")
except TimeoutError as e:
    print(f"Request timed out: {e}")
except ConnectionError as e:
    print(f"Connection failed: {e}")
except ClientError as e:
    print(f"Client error {e.code}: {e}")
except ServerError as e:
    print(f"Server error {e.code}: {e}")
except URLError as e:
    print(f"Invalid URL: {e}")
```

### Error Information
Each exception provides detailed information:

```python
try:
    response = get("https://invalid-domain.com")
except ConnectionError as e:
    print(f"Error: {e}")                    # User-friendly message
    print(f"URL: {e.url}")                  # Affected URL
    print(f"Error Type: {e.error}")         # Specific error code
    print(f"Solution: {e.ConnectionErrors[e.error]['action']}")  # Fix suggestion
```

---

## 📝 Examples

### Web Scraping with Security
```python
from cyberurl import url, get
from bs4 import BeautifulSoup

# Security check before scraping
target = "https://example.com"
u = url(target)

if u.is_malicious():
    print(f"🚫 Blocked: {target} is malicious")
    exit()

# Safe to scrape
response = get(target, timeout=10)
soup = BeautifulSoup(response.text, 'html.parser')
print(soup.title.string)
```

### API Client with Rate Limiting
```python
from cyberurl import Request, URL
import time

class APIClient:
    def __init__(self, base_url, api_key):
        self.base = URL(base_url)
        self.req = Request(self.base)
        self.api_key = api_key
    
    def get(self, endpoint):
        response = self.req.fetch_url(
            headers={"Authorization": f"Bearer {self.api_key}"}
        )
        
        # Handle rate limiting
        if self.req.is_rate_limited():
            retry_after = self.req.get_retry_after() or 60
            print(f"Rate limited. Waiting {retry_after}s")
            time.sleep(retry_after)
            return self.get(endpoint)
        
        return response

# Usage
client = APIClient("https://api.example.com", "your-api-key")
data = client.get("/users")
```

### URL Security Monitor
```python
from cyberurl import url_scanner
import json
from datetime import datetime

class SecurityMonitor:
    def __init__(self, log_file="security_log.json"):
        self.log_file = log_file
        self.logs = []
    
    def check_url(self, url):
        result = url_scanner(url)
        entry = {
            "timestamp": datetime.now().isoformat(),
            "url": url,
            "risk_level": result['OVERALL_RISK']['level'],
            "risk_score": result['OVERALL_RISK']['score'],
            "is_safe": result['OVERALL_RISK']['is_safe'],
            "issues": result['OVERALL_RISK']['factors']
        }
        self.logs.append(entry)
        self.save_log()
        return entry
    
    def save_log(self):
        with open(self.log_file, 'w') as f:
            json.dump(self.logs, f, indent=2)
    
    def get_threats(self):
        return [log for log in self.logs if not log['is_safe']]

# Usage
monitor = SecurityMonitor()
result = monitor.check_url("https://suspicious.top/login")
if not result['is_safe']:
    print(f"⚠️ Threat detected: {result['issues']}")
```

---

## 🤝 Contributing

We welcome contributions! Please follow these steps:

1. **Fork the repository**
2. **Create a feature branch**
   ```bash
   git checkout -b feature/amazing-feature
   ```
3. **Commit your changes**
   ```bash
   git commit -m 'Add amazing feature'
   ```
4. **Push to the branch**
   ```bash
   git push origin feature/amazing-feature
   ```
5. **Open a Pull Request**

### Development Setup
```bash
# Clone the repository
git clone https://github.com/yourusername/cyberurl.git
cd cyberurl

# Install development dependencies
pip install -e .[dev]

# Run tests
pytest tests/

# Run security checks
bandit -r src/

# Check code style
black src/
flake8 src/
```

### Code Style
- Follow PEP 8 guidelines
- Use type hints
- Write comprehensive docstrings
- Include unit tests for new features
- Maintain 90%+ test coverage

---

## 📄 License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

```
MIT License

Copyright (c) 2024 CyberURL Contributors

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

---

## 📊 Project Status

| Category | Status |
|----------|--------|
| **Core Features** | ✅ Complete |
| **Security Scanning** | ✅ Complete |
| **HTTP Client** | ✅ Complete |
| **Cookie Management** | ✅ Complete |
| **Documentation** | ✅ Complete |
| **Test Coverage** | 🚧 85% (Target: 90%) |
| **Type Hints** | ✅ Complete |
| **CI/CD Pipeline** | ✅ Configured |

---

## 🙏 Acknowledgments

- Python's `urllib` and `requests` libraries
- RFC 6265 for cookie specifications
- Community contributors and testers

---

**Made with ❤️ by the CyberURL Team**

*Last Updated: December 2024*