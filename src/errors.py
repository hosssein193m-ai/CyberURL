"""
HTTP Error Handling Module
==========================
This module provides a comprehensive set of exception classes for handling
HTTP-related errors including redirects, client errors, server errors,
SSL/TLS issues, connection problems, and URL-related errors.

Each exception class contains detailed information about the error including
descriptions, solutions, and relevant metadata to help developers quickly
identify and resolve issues.

Classes:
    RedirectError: For HTTP 3xx redirect errors
    ClientError: For HTTP 4xx client errors
    ServerError: For HTTP 5xx server errors
    SSLError: For SSL/TLS related errors
    ConnectionError: For network connection errors
    URLError: For URL parsing and format errors
    HTTPError: For general HTTP protocol errors
    ContentTooShortError: For incomplete content downloads
    
Functions:
    raise_http_error: Convenience function to raise appropriate HTTP exceptions
    http_error: Handle HTTP status codes by description or exception
"""

class RedirectError(OSError):
    """
    Exception raised for HTTP redirect errors (3xx status codes).
    
    Attributes:
        code (int): HTTP status code for the redirect
        filename (str, optional): Associated file name if applicable
        message (str, optional): Custom error message
        Redirection (dict): Mapping of status codes to redirect information
    """
    def __init__(self, code: int, filename: str = None, message: str = None):
        """
        Initialize a RedirectError instance.
        
        Args:
            code (int): HTTP redirect status code
            filename (str, optional): Associated filename
            message (str, optional): Custom error message
        """
        self.code = code
        self.filename = filename
        self.message = message
        
        # Dictionary mapping HTTP redirect status codes to their details
        self.Redirection = {
            300: {"name": "Multiple Choices", "desc": "Multiple choices", "action": "Select one of the options"},
            301: {"name": "Moved Permanently", "desc": "Permanently moved", "action": "Replace with the new address"},
            302: {"name": "Found", "desc": "Found", "action": "Temporarily send the request to another address"},
            303: {"name": "See Other", "desc": "See other", "action": "Go to the new address using the GET method"},
            304: {"name": "Not Modified", "desc": "Not modified", "action": "Use the cache"},
            305: {"name": "Use Proxy", "desc": "Use proxy", "action": "Use the specified proxy"},
            306: {"name": "Switch Proxy", "desc": "Switch proxy", "action": "No longer used"},
            307: {"name": "Temporary Redirect", "desc": "Temporary redirect", "action": "Repeat the request using the same method"},
            308: {"name": "Permanent Redirect", "desc": "Permanent redirect", "action": "Use the new address with the same method"},
        }

    def __str__(self):
        """
        Return a human-readable string representation of the error.
        
        Returns:
            str: Formatted error message with status code, description, and solution
        """
        if self.message:
            return self.message
        if self.code in self.Redirection:
            info = self.Redirection[self.code]
            return f"[{self.code}] {info['name']} - {info['desc']}\nSolution: {info['action']}"
        return f"[{self.code}] Unknown redirect error"


class ClientError(Exception):
    """
    Exception raised for HTTP client errors (4xx status codes).
    
    Attributes:
        code (int): HTTP status code for the client error
        filename (str, optional): Associated file name if applicable
        message (str, optional): Custom error message
        ClientErrors (dict): Mapping of status codes to client error information
    """
    def __init__(self, code: int, filename: str = None, message: str = None):
        """
        Initialize a ClientError instance.
        
        Args:
            code (int): HTTP client error status code (4xx)
            filename (str, optional): Associated filename
            message (str, optional): Custom error message
        """
        self.code = code
        self.filename = filename
        self.message = message
        
        # Dictionary mapping HTTP client error status codes to their details
        self.ClientErrors = {
            400: {"name": "Bad Request", "desc": "Bad request", "action": "Check request parameters"},
            401: {"name": "Unauthorized", "desc": "Unauthorized", "action": "Send valid credentials or token"},
            402: {"name": "Payment Required", "desc": "Payment required", "action": "Complete the payment"},
            403: {"name": "Forbidden", "desc": "Forbidden", "action": "Get the necessary access"},
            404: {"name": "Not Found", "desc": "Not found", "action": "Check the resource address"},
            405: {"name": "Method Not Allowed", "desc": "Method not allowed", "action": "Use the allowed method"},
            406: {"name": "Not Acceptable", "desc": "Not acceptable", "action": "Fix the Accept header"},
            407: {"name": "Proxy Authentication Required", "desc": "Proxy authentication required", "action": "Send proxy credentials"},
            408: {"name": "Request Timeout", "desc": "Request timeout", "action": "Resend the request"},
            409: {"name": "Conflict", "desc": "Conflict", "action": "Resolve the conflicts"},
            410: {"name": "Gone", "desc": "Gone", "action": "Resource no longer exists"},
            411: {"name": "Length Required", "desc": "Length required", "action": "Add the Content-Length header"},
            412: {"name": "Precondition Failed", "desc": "Precondition failed", "action": "Check the preconditions"},
            413: {"name": "Payload Too Large", "desc": "Payload too large", "action": "Reduce the data size"},
            414: {"name": "URI Too Long", "desc": "URI too long", "action": "Shorten the address"},
            415: {"name": "Unsupported Media Type", "desc": "Unsupported media type", "action": "Choose the appropriate Content-Type"},
            416: {"name": "Range Not Satisfiable", "desc": "Range not satisfiable", "action": "Request a valid range"},
            417: {"name": "Expectation Failed", "desc": "Expectation failed", "action": "Fix the Expect header"},
            418: {"name": "I'm a Teapot", "desc": "I'm a teapot", "action": "This is a joke error!"},
            421: {"name": "Misdirected Request", "desc": "Misdirected request", "action": "Send to the correct server"},
            422: {"name": "Unprocessable Entity", "desc": "Unprocessable entity", "action": "Check the sent data"},
            423: {"name": "Locked", "desc": "Locked", "action": "Resource is locked, try later"},
            424: {"name": "Failed Dependency", "desc": "Failed dependency", "action": "Check the dependencies"},
            425: {"name": "Too Early", "desc": "Too early", "action": "Resend the request"},
            426: {"name": "Upgrade Required", "desc": "Upgrade required", "action": "Upgrade the protocol"},
            428: {"name": "Precondition Required", "desc": "Precondition required", "action": "Send the preconditions"},
            429: {"name": "Too Many Requests", "desc": "Too many requests", "action": "Reduce the request rate"},
            431: {"name": "Request Header Fields Too Large", "desc": "Request header fields too large", "action": "Shorten the headers"},
            451: {"name": "Unavailable For Legal Reasons", "desc": "Unavailable for legal reasons", "action": "Access is restricted"},
        }

    def __str__(self):
        """
        Return a human-readable string representation of the error.
        
        Returns:
            str: Formatted error message with status code, description, and solution
        """
        if self.message:
            return self.message
        if self.code in self.ClientErrors:
            info = self.ClientErrors[self.code]
            return f"[{self.code}] {info['name']} - {info['desc']}\nSolution: {info['action']}"
        return f"[{self.code}] Unknown client error"


class ServerError(Exception):
    """
    Exception raised for HTTP server errors (5xx status codes).
    
    Attributes:
        code (int): HTTP status code for the server error
        filename (str, optional): Associated file name if applicable
        message (str, optional): Custom error message
        ServerErrors (dict): Mapping of status codes to server error information
    """
    def __init__(self, code: int, filename: str = None, message: str = None):
        """
        Initialize a ServerError instance.
        
        Args:
            code (int): HTTP server error status code (5xx)
            filename (str, optional): Associated filename
            message (str, optional): Custom error message
        """
        self.code = code
        self.filename = filename
        self.message = message
        
        # Dictionary mapping HTTP server error status codes to their details
        self.ServerErrors = {
            500: {"name": "Internal Server Error", "desc": "Internal server error", "action": "Check server logs"},
            501: {"name": "Not Implemented", "desc": "Not implemented", "action": "Feature not supported yet"},
            502: {"name": "Bad Gateway", "desc": "Bad gateway", "action": "Check upstream server"},
            503: {"name": "Service Unavailable", "desc": "Service unavailable", "action": "Try again later"},
            504: {"name": "Gateway Timeout", "desc": "Gateway timeout", "action": "Check upstream server timeout"},
            505: {"name": "HTTP Version Not Supported", "desc": "HTTP version not supported", "action": "Use supported HTTP version"},
            506: {"name": "Variant Also Negotiates", "desc": "Variant also negotiates", "action": "Fix server configuration"},
            507: {"name": "Insufficient Storage", "desc": "Insufficient storage", "action": "Free up disk space"},
            508: {"name": "Loop Detected", "desc": "Loop detected", "action": "Fix infinite loop in the request"},
            510: {"name": "Not Extended", "desc": "Not extended", "action": "Add required extensions"},
            511: {"name": "Network Authentication Required", "desc": "Network authentication required", "action": "Authenticate to access the network"},
        }

    def __str__(self):
        """
        Return a human-readable string representation of the error.
        
        Returns:
            str: Formatted error message with status code, description, and solution
        """
        if self.message:
            return self.message
        if self.code in self.ServerErrors:
            info = self.ServerErrors[self.code]
            return f"[{self.code}] {info['name']} - {info['desc']}\nSolution: {info['action']}"
        return f"[{self.code}] Unknown server error"


class SSLError(Exception):
    """
    Exception raised for SSL/TLS-related errors.
    
    Attributes:
        message (str, optional): Custom error message
        filename (str, optional): Associated file name if applicable
        error (str, optional): Specific SSL error type identifier
        SSLErrors (dict): Mapping of error types to their details
    """
    def __init__(self, message: str = None, filename: str = None, error: str = None):
        """
        Initialize an SSLError instance.
        
        Args:
            message (str, optional): Custom error message
            filename (str, optional): Associated filename
            error (str, optional): SSL error type (e.g., 'CERT_EXPIRED')
        """
        self.message = message
        self.filename = filename
        self.error = error
        
        # Dictionary mapping SSL error types to their details
        self.SSLErrors = {
            "CERT_EXPIRED": {"name": "Certificate Expired", "desc": "SSL certificate has expired", "action": "Renew the SSL certificate"},
            "CERT_REVOKED": {"name": "Certificate Revoked", "desc": "SSL certificate has been revoked", "action": "Get a new certificate"},
            "CERT_INVALID": {"name": "Invalid Certificate", "desc": "SSL certificate is invalid", "action": "Check certificate configuration"},
            "HOSTNAME_MISMATCH": {"name": "Hostname Mismatch", "desc": "Certificate does not match hostname", "action": "Fix the certificate's CN/SAN"},
            "SELF_SIGNED": {"name": "Self-Signed Certificate", "desc": "Self-signed certificate detected", "action": "Accept it or use a valid certificate"},
            "CONNECTION_REFUSED": {"name": "Connection Refused", "desc": "SSL connection was refused", "action": "Check if SSL is enabled on server"},
            "HANDSHAKE_FAILED": {"name": "Handshake Failed", "desc": "SSL handshake failed", "action": "Check SSL/TLS versions and ciphers"},
            "UNKNOWN": {"name": "Unknown SSL Error", "desc": "Unknown SSL error occurred", "action": "Check SSL configuration and logs"},
        }

    def __str__(self):
        """
        Return a human-readable string representation of the error.
        
        Returns:
            str: Formatted error message with description and solution
        """
        if self.message:
            return self.message
        if self.error in self.SSLErrors:
            info = self.SSLErrors[self.error]
            return f"SSL Error: {info['name']} - {info['desc']}\nSolution: {info['action']}"
        return "SSL Error: Unknown SSL/TLS error"


class ConnectionError(Exception):
    """
    Exception raised for network connection-related errors.
    
    Attributes:
        message (str, optional): Custom error message
        filename (str, optional): Associated file name if applicable
        url (str, optional): URL that caused the error
        error (str, optional): Specific connection error type identifier
        ConnectionErrors (dict): Mapping of error types to their details
    """
    def __init__(self, message: str = None, filename: str = None, url: str = None, error: str = None):
        """
        Initialize a ConnectionError instance.
        
        Args:
            message (str, optional): Custom error message
            filename (str, optional): Associated filename
            url (str, optional): URL that caused the error
            error (str, optional): Connection error type
        """
        self.message = message
        self.filename = filename
        self.url = url
        self.error = error
        
        # Dictionary mapping connection error types to their details
        self.ConnectionErrors = {
            "CONNECTION_REFUSED": {"name": "Connection Refused", "desc": "Connection was refused by the server", "action": "Check if the server is running"},
            "CONNECTION_TIMEOUT": {"name": "Connection Timeout", "desc": "Connection timed out", "action": "Increase timeout or check network"},
            "NETWORK_UNREACHABLE": {"name": "Network Unreachable", "desc": "Network is unreachable", "action": "Check network connection"},
            "HOST_UNREACHABLE": {"name": "Host Unreachable", "desc": "Host is unreachable", "action": "Check the host address"},
            "PORT_UNREACHABLE": {"name": "Port Unreachable", "desc": "Port is unreachable", "action": "Check if the port is open"},
            "DNS_FAILED": {"name": "DNS Resolution Failed", "desc": "DNS resolution failed", "action": "Check DNS configuration"},
            "RESET": {"name": "Connection Reset", "desc": "Connection was reset", "action": "Check server stability"},
            "ABORTED": {"name": "Connection Aborted", "desc": "Connection was aborted", "action": "Check if the connection was interrupted"},
            "UNKNOWN": {"name": "Unknown Connection Error", "desc": "Unknown connection error", "action": "Check connection logs"},
        }

    def __str__(self):
        """
        Return a human-readable string representation of the error.
        
        Returns:
            str: Formatted error message with URL, description, and solution
        """
        if self.message:
            return self.message
        error_str = f"Connection Error"
        if self.url:
            error_str += f" ({self.url})"
        if self.error in self.ConnectionErrors:
            info = self.ConnectionErrors[self.error]
            error_str += f": {info['name']} - {info['desc']}\nSolution: {info['action']}"
        else:
            error_str += ": Unknown error"
        return error_str


class URLError(Exception):
    """
    Exception raised for URL-related errors (parsing, format, etc.).
    
    Attributes:
        message (str, optional): Custom error message
        url (str, optional): URL that caused the error
        error (str, optional): Specific URL error type identifier
        URLErrors (dict): Mapping of error types to their details
    """
    def __init__(self, message: str = None, url: str = None, error: str = None):
        """
        Initialize a URLError instance.
        
        Args:
            message (str, optional): Custom error message
            url (str, optional): URL that caused the error
            error (str, optional): URL error type
        """
        self.message = message
        self.url = url
        self.error = error
        
        # Dictionary mapping URL error types to their details
        self.URLErrors = {
            "INVALID_URL": {"name": "Invalid URL", "desc": "URL format is invalid", "action": "Check the URL syntax"},
            "UNSUPPORTED_PROTOCOL": {"name": "Unsupported Protocol", "desc": "Protocol is not supported", "action": "Use http or https protocol"},
            "DNS_FAILED": {"name": "DNS Resolution Failed", "desc": "Could not resolve hostname", "action": "Check DNS configuration or hostname"},
            "UNKNOWN": {"name": "Unknown URL Error", "desc": "Unknown URL error occurred", "action": "Check the URL and try again"},
        }

    def __str__(self):
        """
        Return a human-readable string representation of the error.
        
        Returns:
            str: Formatted error message with URL, description, and solution
        """
        if self.message:
            return self.message
        error_str = f"URL Error"
        if self.url:
            error_str += f" ({self.url})"
        if self.error in self.URLErrors:
            info = self.URLErrors[self.error]
            error_str += f": {info['name']} - {info['desc']}\nSolution: {info['action']}"
        return error_str


class HTTPError(Exception):
    """
    Exception raised for general HTTP protocol errors.
    
    Attributes:
        code (int, optional): HTTP status code
        message (str, optional): Custom error message
        url (str, optional): URL that caused the error
    """
    def __init__(self, code: int = None, message: str = None, url: str = None):
        """
        Initialize an HTTPError instance.
        
        Args:
            code (int, optional): HTTP status code
            message (str, optional): Custom error message
            url (str, optional): URL that caused the error
        """
        self.code = code
        self.message = message
        self.url = url
        

    def __str__(self):
        """
        Return a human-readable string representation of the error.
        
        Returns:
            str: Formatted error message with status code and URL
        """
        if self.message:
            return self.message
        return f"HTTP Error {self.code} at {self.url}" if self.url else f"HTTP Error {self.code}"


class ContentTooShortError(Exception):
    """
    Exception raised when received content is shorter than expected.
    
    Attributes:
        message (str, optional): Custom error message
        expected (int, optional): Expected number of bytes
        received (int, optional): Actual number of bytes received
        url (str, optional): URL that caused the error
    """
    def __init__(self, message: str = None, expected: int = None, received: int = None, url: str = None):
        """
        Initialize a ContentTooShortError instance.
        
        Args:
            message (str, optional): Custom error message
            expected (int, optional): Expected content length in bytes
            received (int, optional): Actual content length received in bytes
            url (str, optional): URL that caused the error
        """
        self.message = message
        self.expected = expected
        self.received = received
        self.url = url

    def __str__(self):
        """
        Return a human-readable string representation of the error.
        
        Returns:
            str: Formatted error message with expected/received byte counts and URL
        """
        if self.message:
            return self.message
        return (f"Content Too Short: Expected {self.expected} bytes, "
                f"but received {self.received} bytes from {self.url}")

class TimeoutError(Exception):
    """
    Exception raised for request timeout errors.
    
    Attributes:
        message (str, optional): Custom error message
        url (str, optional): URL that caused the timeout
        timeout (float, optional): Timeout duration in seconds
        error (str, optional): Specific timeout error type identifier
        TimeoutErrors (dict): Mapping of timeout error types to their details
    """
    def __init__(self, message: str = None, url: str = None, timeout: float = None, error: str = None):
        """
        Initialize a TimeoutError instance.
        
        Args:
            message (str, optional): Custom error message
            url (str, optional): URL that caused the timeout
            timeout (float, optional): Timeout duration in seconds
            error (str, optional): Timeout error type
        """
        self.message = message
        self.url = url
        self.timeout = timeout
        self.error = error
        
        # Dictionary mapping timeout error types to their details
        self.TimeoutErrors = {
            "CONNECT_TIMEOUT": {
                "name": "Connection Timeout", 
                "desc": "Failed to establish connection within the timeout period", 
                "action": "Check network connectivity, increase timeout value, or verify server is responsive"
            },
            "READ_TIMEOUT": {
                "name": "Read Timeout", 
                "desc": "Server failed to send data within the timeout period", 
                "action": "Increase read timeout, check server performance, or retry the request"
            },
            "WRITE_TIMEOUT": {
                "name": "Write Timeout", 
                "desc": "Failed to send request data within the timeout period", 
                "action": "Check network speed, reduce request size, or increase write timeout"
            },
            "POOL_TIMEOUT": {
                "name": "Connection Pool Timeout", 
                "desc": "Failed to acquire a connection from the pool within timeout", 
                "action": "Increase pool size or pool timeout, check for connection leaks"
            },
            "DNS_TIMEOUT": {
                "name": "DNS Resolution Timeout", 
                "desc": "DNS resolution exceeded the timeout limit", 
                "action": "Check DNS server responsiveness, use alternative DNS, or increase DNS timeout"
            },
            "UNKNOWN": {
                "name": "Unknown Timeout Error", 
                "desc": "An unknown timeout error occurred", 
                "action": "Check network conditions and increase timeout values"
            },
        }

    def __str__(self):
        """
        Return a human-readable string representation of the timeout error.
        
        Returns:
            str: Formatted error message with timeout details, description, and solution
        """
        if self.message:
            return self.message
        
        error_str = "Timeout Error"
        
        if self.url:
            error_str += f" for {self.url}"
        
        if self.timeout:
            error_str += f" (timeout: {self.timeout}s)"
            
        if self.error in self.TimeoutErrors:
            info = self.TimeoutErrors[self.error]
            error_str += f": {info['name']} - {info['desc']}\nSolution: {info['action']}"
        else:
            error_str += ": Request exceeded the maximum allowed time"
            
        return error_str


class RequestError(Exception):
    """
    Exception raised for general request-related errors.
    
    Attributes:
        message (str, optional): Custom error message
        url (str, optional): URL that caused the error
        method (str, optional): HTTP method used (GET, POST, etc.)
        error (str, optional): Specific request error type identifier
        response (object, optional): Response object if available
        RequestErrors (dict): Mapping of request error types to their details
    """
    def __init__(self, message: str = None, url: str = None, method: str = None, 
                 error: str = None, response = None):
        """
        Initialize a RequestError instance.
        
        Args:
            message (str, optional): Custom error message
            url (str, optional): URL that caused the error
            method (str, optional): HTTP method used (GET, POST, PUT, etc.)
            error (str, optional): Request error type
            response (object, optional): Response object if available
        """
        self.message = message
        self.url = url
        self.method = method
        self.error = error
        self.response = response
        
        # Dictionary mapping request error types to their details
        self.RequestErrors = {
            "INVALID_METHOD": {
                "name": "Invalid HTTP Method", 
                "desc": "The HTTP method used is not valid or not supported", 
                "action": "Use a valid HTTP method (GET, POST, PUT, DELETE, etc.)"
            },
            "INVALID_HEADERS": {
                "name": "Invalid Headers", 
                "desc": "Request headers are malformed or invalid", 
                "action": "Check header format and values for compliance with HTTP standards"
            },
            "INVALID_BODY": {
                "name": "Invalid Request Body", 
                "desc": "Request body is malformed or contains invalid data", 
                "action": "Validate request body format, encoding, and content type"
            },
            "TOO_MANY_REDIRECTS": {
                "name": "Too Many Redirects", 
                "desc": "Request exceeded the maximum number of allowed redirects", 
                "action": "Check for redirect loops, increase max redirects, or handle redirects manually"
            },
            "REQUEST_CANCELLED": {
                "name": "Request Cancelled", 
                "desc": "The request was cancelled before completion", 
                "action": "Check if the request was intentionally cancelled or interrupted"
            },
            "CHUNKED_ENCODING_ERROR": {
                "name": "Chunked Encoding Error", 
                "desc": "Error in chunked transfer encoding", 
                "action": "Check server's chunked encoding implementation or disable chunked encoding"
            },
            "STREAM_ERROR": {
                "name": "Stream Error", 
                "desc": "Error occurred while streaming request/response data", 
                "action": "Check network stability and stream handling implementation"
            },
            "SESSION_EXPIRED": {
                "name": "Session Expired", 
                "desc": "The session or authentication has expired", 
                "action": "Re-authenticate and create a new session"
            },
            "MAX_RETRIES_EXCEEDED": {
                "name": "Maximum Retries Exceeded", 
                "desc": "Request failed after exhausting all retry attempts", 
                "action": "Check network stability, increase retry count, or implement exponential backoff"
            },
            "UNKNOWN": {
                "name": "Unknown Request Error", 
                "desc": "An unknown request error occurred", 
                "action": "Check request configuration and logs for more details"
            },
        }

    def __str__(self):
        """
        Return a human-readable string representation of the request error.
        
        Returns:
            str: Formatted error message with request details, description, and solution
        """
        if self.message:
            return self.message
        
        error_str = "Request Error"
        
        if self.method:
            error_str += f" [{self.method}]"
            
        if self.url:
            error_str += f" for {self.url}"
            
        if self.error in self.RequestErrors:
            info = self.RequestErrors[self.error]
            error_str += f": {info['name']} - {info['desc']}\nSolution: {info['action']}"
        else:
            error_str += ": Request could not be completed"
            
        if self.response is not None:
            error_str += f"\nResponse status: {getattr(self.response, 'status_code', 'N/A')}"
            
        return error_str

class CookieError(Exception):
    """
    Exception raised for HTTP Cookie-related errors.
    
    Attributes:
        message (str, optional): Custom error message
        cookie_name (str, optional): Name of the problematic cookie
        url (str, optional): URL associated with the cookie error
        error (str, optional): Specific cookie error type identifier
        CookieErrors (dict): Mapping of cookie error types to their details
    """
    def __init__(self, message: str = None, cookie_name: str = None, url: str = None, error: str = None):
        """
        Initialize a CookieError instance.
        
        Args:
            message (str, optional): Custom error message
            cookie_name (str, optional): Name of the cookie that caused the error
            url (str, optional): URL associated with the cookie error
            error (str, optional): Cookie error type
        """
        self.message = message
        self.cookie_name = cookie_name
        self.url = url
        self.error = error
        
        # Dictionary mapping cookie error types to their details
        self.CookieErrors = {
            "INVALID_COOKIE": {
                "name": "Invalid Cookie", 
                "desc": "Cookie format or value is invalid", 
                "action": "Check cookie name, value, and format for compliance with RFC 6265"
            },
            "COOKIE_EXPIRED": {
                "name": "Cookie Expired", 
                "desc": "The cookie has expired and is no longer valid", 
                "action": "Refresh the cookie by re-authenticating or requesting a new cookie"
            },
            "COOKIE_TOO_LARGE": {
                "name": "Cookie Too Large", 
                "desc": "Cookie size exceeds the maximum allowed limit", 
                "action": "Reduce cookie size (max 4096 bytes per cookie, 50 cookies per domain)"
            },
            "TOO_MANY_COOKIES": {
                "name": "Too Many Cookies", 
                "desc": "Number of cookies exceeds the maximum limit", 
                "action": "Remove unnecessary cookies or use alternative storage methods"
            },
            "COOKIE_DOMAIN_MISMATCH": {
                "name": "Cookie Domain Mismatch", 
                "desc": "Cookie domain does not match the request domain", 
                "action": "Check cookie domain attribute and ensure it matches the target domain"
            },
            "COOKIE_PATH_MISMATCH": {
                "name": "Cookie Path Mismatch", 
                "desc": "Cookie path does not match the request path", 
                "action": "Check cookie path attribute and ensure it matches the request path"
            },
            "SECURE_COOKIE_INSECURE": {
                "name": "Secure Cookie on Insecure Connection", 
                "desc": "Secure cookie is being sent over non-HTTPS connection", 
                "action": "Use HTTPS connection for secure cookies or remove Secure flag"
            },
            "HTTPONLY_COOKIE_ACCESS": {
                "name": "HttpOnly Cookie Access Denied", 
                "desc": "Attempt to access HttpOnly cookie via non-HTTP means", 
                "action": "Access HttpOnly cookies only through HTTP responses, not via scripts"
            },
            "SAMESTE_VIOLATION": {
                "name": "SameSite Cookie Violation", 
                "desc": "Cookie was blocked due to SameSite policy restrictions", 
                "action": "Adjust SameSite attribute (Strict, Lax, or None) based on cross-site requirements"
            },
            "COOKIE_BLOCKED": {
                "name": "Cookie Blocked", 
                "desc": "Cookie was blocked by browser or server policy", 
                "action": "Check browser privacy settings, third-party cookie restrictions, or server cookie policies"
            },
            "COOKIE_STORE_ERROR": {
                "name": "Cookie Store Error", 
                "desc": "Failed to store or retrieve cookie from cookie jar", 
                "action": "Check cookie storage implementation and file permissions"
            },
            "COOKIE_SERIALIZATION_ERROR": {
                "name": "Cookie Serialization Error", 
                "desc": "Failed to serialize or deserialize cookie data", 
                "action": "Check cookie encoding and ensure proper serialization format"
            },
            "THIRD_PARTY_COOKIE_BLOCKED": {
                "name": "Third-Party Cookie Blocked", 
                "desc": "Third-party cookie was blocked by browser policy", 
                "action": "Use first-party cookies or implement alternative tracking mechanisms"
            },
            "UNKNOWN": {
                "name": "Unknown Cookie Error", 
                "desc": "An unknown cookie error occurred", 
                "action": "Check cookie configuration and HTTP headers for more details"
            },
        }

    def __str__(self):
        """
        Return a human-readable string representation of the cookie error.
        
        Returns:
            str: Formatted error message with cookie details, description, and solution
        """
        if self.message:
            return self.message
        
        error_str = "Cookie Error"
        
        if self.cookie_name:
            error_str += f" for cookie '{self.cookie_name}'"
            
        if self.url:
            error_str += f" at {self.url}"
            
        if self.error in self.CookieErrors:
            info = self.CookieErrors[self.error]
            error_str += f": {info['name']} - {info['desc']}\nSolution: {info['action']}"
        else:
            error_str += ": Cookie-related operation failed"
            
        return error_str

def raise_http_error(error_type: str, details: str = None, code: int = None):
    """
    Convenience function to raise common HTTP errors by type.
    
    Args:
        error_type (str): Type of error to raise (e.g., 'protocol', 'domain', 'invalid_url')
        details (str, optional): Additional error details
        code (int, optional): HTTP status code for the error
        
    Raises:
        URLError: For URL-related errors
        ConnectionError: For connection-related errors
        TimeoutError: For timeout-related errors
        RequestError: For request-related errors
        ClientError: For HTTP client errors
        ServerError: For HTTP server errors
        RedirectError: For HTTP redirect errors
        SSLError: For SSL/TLS errors
        CookieError: For cookie-related errors
        ValueError: If the error_type is unknown
        
    Example:
        >>> raise_http_error('not_found', 'Resource missing', 404)
        Raises ClientError with appropriate message
    """
    # Mapping of error types to their default messages and exception classes
    errors = {
        "protocol": ("Protocol unspecified or invalid", URLError),
        "domain": ("Domain unspecified", URLError),
        "invalid_url": ("Invalid URL entered", URLError),
        "connection": ("Connection to server failed", ConnectionError),
        "timeout": ("Connection to server timed out", TimeoutError),
        "connect_timeout": ("Connection timeout occurred", TimeoutError),
        "read_timeout": ("Read timeout occurred", TimeoutError),
        "request_error": ("Request could not be completed", RequestError),
        "request_cancelled": ("Request was cancelled", RequestError),
        "too_many_redirects": ("Too many redirects", RequestError),
        "max_retries_exceeded": ("Maximum retries exceeded", RequestError),
        "not_found": ("Address not found (404)", ClientError),
        "forbidden": ("Access to address forbidden (403)", ClientError),
        "server_error": ("Internal server error (500)", ServerError),
        "redirect": ("Too many redirects", RedirectError),
        "ssl": ("SSL certificate validation error", SSLError),
        "parse": ("URL parsing error", URLError),
        "encoding": ("Character encoding error", URLError),
        "permission": ("File or resource access error", ConnectionError),
        "cookie_invalid": ("Invalid cookie format or value", CookieError),
        "cookie_expired": ("Cookie has expired", CookieError),
        "cookie_too_large": ("Cookie size exceeds maximum limit", CookieError),
        "cookie_blocked": ("Cookie was blocked by policy", CookieError),
        "cookie_domain_mismatch": ("Cookie domain does not match", CookieError),
        "cookie_secure_violation": ("Secure cookie violation", CookieError),
        "cookie_samesite_violation": ("SameSite cookie violation", CookieError),
        "too_many_cookies": ("Too many cookies in request", CookieError),
    }
    
    # Look up the error type and raise the appropriate exception
    if error_type.lower() in errors:
        message, exc_class = errors[error_type.lower()]
        if details:
            message = f"{message} - {details}"
        if code:
            raise exc_class(code=code, message=message)
        raise exc_class(message=message)
    else:
        raise ValueError(f"Unknown error type: {error_type}")


def http_error(code: int, raise_error: bool = True) -> str | None:
    """
    Handle HTTP status codes by either returning their description or raising an exception.
    
    Args:
        code (int): HTTP status code to handle
        raise_error (bool, optional): If True, raise an appropriate exception;
                                     if False, return the status description
        
    Returns:
        str | None: Status description if raise_error is False, otherwise None
        
    Raises:
        RedirectError: For 3xx status codes (when raise_error is True)
        ClientError: For 4xx status codes (when raise_error is True)
        ServerError: For 5xx status codes (when raise_error is True)
        HTTPError: For other status codes (when raise_error is True)
        
    Example:
        >>> http_error(404, raise_error=False)
        'Not Found'
        >>> http_error(301, raise_error=True)
        Raises RedirectError
    """
    # Import constants module for HTTP status code definitions
    from .constants import http_errors
    status_codes = http_errors
    
    # Check if the status code exists in the mapping
    if code in status_codes:
        text = status_codes[code]
        
        # If not raising an error, just return the description
        if not raise_error:
            return text
        else:
            # Raise the appropriate exception based on status code range
            if 300 <= code < 400:
                raise RedirectError(code=code, message=f"{text} (Redirect)")
            elif 400 <= code < 500:
                raise ClientError(code=code, message=f"{text} (Client Error)")
            elif 500 <= code < 600:
                raise ServerError(code=code, message=f"{text} (Server Error)")
            else:
                raise HTTPError(code=code, message=f"{text}")
    return None