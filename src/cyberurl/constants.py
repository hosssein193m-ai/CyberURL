"""
CyberURL Constants Module
======================
This module contains all constant definitions used throughout the CyberURL library.
Includes protocol lists, HTTP status codes, error mappings, MIME types, 
common ports, and other configuration constants.
"""

# ============================================================================
# SUPPORTED PROTOCOLS
# ============================================================================
protocols = [
    # Web Protocols
    "http", "https", "ws", "wss",
    
    # File Transfer Protocols
    "ftp", "ftps", "sftp",
    
    # Email Protocols
    "mailto", "smtp", "smtps", "imap", "imaps", "pop3", "pop3s",
    
    # Remote Access Protocols
    "ssh", "telnet",
    
    # Streaming Protocols
    "rtsp", "rtmp",
    
    # Data & Storage Protocols
    "file", "data", "blob",
    
    # Database Protocols
    "mongodb", "mysql", "postgresql", "redis", "sqlite",
    
    # Legacy & Specialized Protocols
    "gopher", "news", "nntp", "irc", "ircs", "xmpp",
    
    # Directory & Network Protocols
    "ldap", "ldaps", "nfs", "smb", "cifs",
    
    # WebDAV & Dictionary Protocols
    "dav", "davs", "dict",
    
    # Package Manager Protocols
    "apt", "apt+http", "snap",
    
    # App Store & Market Protocols
    "market", "itms",
    
    # P2P & Blockchain Protocols
    "magnet", "torrent", "bitcoin", "ethereum",
    
    # Browser-specific Protocols
    "about", "chrome", "edge", "firefox", "opera",
    
    # Mobile & Deep Link Protocols
    "android", "intent", "app",
    
    # Messaging & Communication Protocols
    "tg", "whatsapp", "viber", "skype", "zoommtg", "teams", "slack", "discord",
    
    # Version Control Protocols
    "git", "svn", "rsync",
    
    # Content & Feed Protocols
    "feed", "rss", "atom", "podcast",
    
    # Media & Entertainment Protocols
    "steam", "spotify", "apple-music", "youtube"
]


# ============================================================================
# DEFAULT PORTS FOR PROTOCOLS
# ============================================================================
default_ports = {
    "http": 80,
    "https": 443,
    "ftp": 21,
    "ftps": 990,
    "sftp": 22,
    "ssh": 22,
    "telnet": 23,
    "smtp": 25,
    "smtps": 465,
    "imap": 143,
    "imaps": 993,
    "pop3": 110,
    "pop3s": 995,
    "ws": 80,
    "wss": 443,
    "rtsp": 554,
    "rtmp": 1935,
    "mongodb": 27017,
    "mysql": 3306,
    "postgresql": 5432,
    "redis": 6379,
    "ldap": 389,
    "ldaps": 636,
    "nfs": 2049,
    "smb": 445,
    "irc": 194,
    "ircs": 6697,
    "xmpp": 5222,
    "git": 9418,
    "svn": 3690,
    "rsync": 873,
    "gopher": 70,
    "nntp": 119,
    "dict": 2628,
    "sqlite": None  # SQLite has no network port
}


# ============================================================================
# SECURE PROTOCOLS
# ============================================================================
secure_protocols = [
    "https", "wss", "ftps", "smtps", "imaps", "pop3s",
    "ircs", "ldaps", "davs", "ssh", "sftp"
]


# ============================================================================
# HTTP STATUS CODES
# ============================================================================
http = {
    # Informational responses (1xx)
    100: "Continue",
    101: "Switching Protocols",
    102: "Processing",
    103: "Early Hints",
    
    # Successful responses (2xx)
    200: "OK",
    201: "Created",
    202: "Accepted",
    203: "Non-Authoritative Information",
    204: "No Content",
    205: "Reset Content",
    206: "Partial Content",
    207: "Multi-Status",
    208: "Already Reported",
    226: "IM Used",
    
    # Redirection messages (3xx)
    300: "Multiple Choices",
    301: "Moved Permanently",
    302: "Found",
    303: "See Other",
    304: "Not Modified",
    305: "Use Proxy",
    306: "Switch Proxy",
    307: "Temporary Redirect",
    308: "Permanent Redirect",
    
    # Client error responses (4xx)
    400: "Bad Request",
    401: "Unauthorized",
    402: "Payment Required",
    403: "Forbidden",
    404: "Not Found",
    405: "Method Not Allowed",
    406: "Not Acceptable",
    407: "Proxy Authentication Required",
    408: "Request Timeout",
    409: "Conflict",
    410: "Gone",
    411: "Length Required",
    412: "Precondition Failed",
    413: "Payload Too Large",
    414: "URI Too Long",
    415: "Unsupported Media Type",
    416: "Range Not Satisfiable",
    417: "Expectation Failed",
    418: "I'm a teapot",
    421: "Misdirected Request",
    422: "Unprocessable Entity",
    423: "Locked",
    424: "Failed Dependency",
    425: "Too Early",
    426: "Upgrade Required",
    428: "Precondition Required",
    429: "Too Many Requests",
    431: "Request Header Fields Too Large",
    451: "Unavailable For Legal Reasons",
    
    # Server error responses (5xx)
    500: "Internal Server Error",
    501: "Not Implemented",
    502: "Bad Gateway",
    503: "Service Unavailable",
    504: "Gateway Timeout",
    505: "HTTP Version Not Supported",
    506: "Variant Also Negotiates",
    507: "Insufficient Storage",
    508: "Loop Detected",
    510: "Not Extended",
    511: "Network Authentication Required"
}


# ============================================================================
# HTTP ERROR CODES (4xx & 5xx)
# ============================================================================
http_errors = {
    # Client Errors (4xx)
    400: "Bad Request",
    401: "Unauthorized",
    402: "Payment Required",
    403: "Forbidden",
    404: "Not Found",
    405: "Method Not Allowed",
    406: "Not Acceptable",
    407: "Proxy Authentication Required",
    408: "Request Timeout",
    409: "Conflict",
    410: "Gone",
    411: "Length Required",
    412: "Precondition Failed",
    413: "Payload Too Large",
    414: "URI Too Long",
    415: "Unsupported Media Type",
    416: "Range Not Satisfiable",
    417: "Expectation Failed",
    418: "I'm a teapot",
    421: "Misdirected Request",
    422: "Unprocessable Entity",
    423: "Locked",
    424: "Failed Dependency",
    425: "Too Early",
    426: "Upgrade Required",
    428: "Precondition Required",
    429: "Too Many Requests",
    431: "Request Header Fields Too Large",
    451: "Unavailable For Legal Reasons",
    
    # Server Errors (5xx)
    500: "Internal Server Error",
    501: "Not Implemented",
    502: "Bad Gateway",
    503: "Service Unavailable",
    504: "Gateway Timeout",
    505: "HTTP Version Not Supported",
    506: "Variant Also Negotiates",
    507: "Insufficient Storage",
    508: "Loop Detected",
    510: "Not Extended",
    511: "Network Authentication Required"
}


# ============================================================================
# HTTP SUCCESS CODES (2xx)
# ============================================================================
http_success = {
    200: "OK",
    201: "Created",
    202: "Accepted",
    203: "Non-Authoritative Information",
    204: "No Content",
    205: "Reset Content",
    206: "Partial Content",
    207: "Multi-Status",
    208: "Already Reported",
    226: "IM Used"
}


# ============================================================================
# HTTP REDIRECT CODES (3xx)
# ============================================================================
http_redirect = {
    300: "Multiple Choices",
    301: "Moved Permanently",
    302: "Found",
    303: "See Other",
    304: "Not Modified",
    305: "Use Proxy",
    306: "Switch Proxy",
    307: "Temporary Redirect",
    308: "Permanent Redirect"
}


# ============================================================================
# COMMON MIME TYPES
# ============================================================================
mime_types = {
    # Text
    "txt": "text/plain",
    "html": "text/html",
    "htm": "text/html",
    "css": "text/css",
    "csv": "text/csv",
    "xml": "text/xml",
    "js": "text/javascript",
    "json": "application/json",
    
    # Images
    "png": "image/png",
    "jpg": "image/jpeg",
    "jpeg": "image/jpeg",
    "gif": "image/gif",
    "svg": "image/svg+xml",
    "ico": "image/x-icon",
    "webp": "image/webp",
    "bmp": "image/bmp",
    "tiff": "image/tiff",
    
    # Audio
    "mp3": "audio/mpeg",
    "wav": "audio/wav",
    "ogg": "audio/ogg",
    "flac": "audio/flac",
    "aac": "audio/aac",
    "m4a": "audio/mp4",
    
    # Video
    "mp4": "video/mp4",
    "webm": "video/webm",
    "avi": "video/x-msvideo",
    "mov": "video/quicktime",
    "mkv": "video/x-matroska",
    "wmv": "video/x-ms-wmv",
    "flv": "video/x-flv",
    
    # Documents
    "pdf": "application/pdf",
    "doc": "application/msword",
    "docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    "xls": "application/vnd.ms-excel",
    "xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    "ppt": "application/vnd.ms-powerpoint",
    "pptx": "application/vnd.openxmlformats-officedocument.presentationml.presentation",
    
    # Archives
    "zip": "application/zip",
    "rar": "application/x-rar-compressed",
    "tar": "application/x-tar",
    "gz": "application/gzip",
    "7z": "application/x-7z-compressed",
    
    # Applications
    "exe": "application/x-msdownload",
    "apk": "application/vnd.android.package-archive",
    "bin": "application/octet-stream",
    "iso": "application/x-iso9660-image",
    
    # Web
    "woff": "font/woff",
    "woff2": "font/woff2",
    "ttf": "font/ttf",
    "eot": "application/vnd.ms-fontobject",
    "wasm": "application/wasm"
}


# ============================================================================
# URL CHARACTER SETS
# ============================================================================
# Reserved characters that have special meaning in URLs
reserved_chars = "!*'();:@&=+$,/?#[]"

# Unreserved characters that are allowed in URLs
unreserved_chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_.~"

# Characters that should be percent-encoded in URLs
unsafe_chars = " \"<>%{}|\\^~[]`"


# ============================================================================
# REQUEST METHODS
# ============================================================================
http_methods = [
    "GET",
    "HEAD",
    "POST",
    "PUT",
    "DELETE",
    "CONNECT",
    "OPTIONS",
    "TRACE",
    "PATCH"
]


# ============================================================================
# REQUEST HEADERS
# ============================================================================
common_headers = {
    "user_agent": "CyberURL/1.0",
    "accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "accept_language": "en-US,en;q=0.5",
    "accept_encoding": "gzip, deflate, br",
    "connection": "keep-alive",
    "cache_control": "max-age=0"
}


# ============================================================================
# TIMEOUT DEFAULTS
# ============================================================================
default_timeout = 30  # seconds
connect_timeout = 10  # seconds
read_timeout = 30     # seconds
max_redirects = 10    # maximum number of redirects to follow
# =====================================================
# 1. List of secure protocols (✅ Allowed)
# =====================================================
SECURE_PROTOCOLS = {
    'https',   # بدون : 
    'wss',
    'ftps',
    'sftp',
    'ssh',
    'mailto',
    'tel',
    'sms',
    'facetime',
    'skype',
    'whatsapp',
    'itms',
}

# =====================================================
# 2. List of conditional protocols (⚠️ Proceed with caution)
# =====================================================
CONDITIONAL_PROTOCOLS = {
    'http',
    'ws',
    'ftp',
    'git',
    'rsync',
    'blob',
    'filesystem',
    'magnet',
    'rtsp',
    'rtmp',
    'webcal',
    'mms',
    'ed2k',
}

# =====================================================
# 3. List of dangerous/unsafe protocols (🚫 Blocked)
# =====================================================
DANGEROUS_PROTOCOLS = {
    'telnet',
    'gopher',
    'news',
    'nntp',
    'prospero',
    'wais',
    'z39.50',
}