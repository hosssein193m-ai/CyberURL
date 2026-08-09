"""
URL Scanner Module - Comprehensive URL Security Analysis

This module provides a robust URL scanning system that analyzes various aspects
of a URL to determine its safety and detect potential phishing, malware, or
suspicious activities. The scanner performs multiple security checks including
protocol validation, domain analysis, keyword detection, and risk assessment.

Classes:
    URLScanner: Main scanner class that performs comprehensive URL analysis

Usage:
    scanner = URLScanner("https://example.com")
    result = scanner.scan_url()
    print(result['OVERALL_RISK']['level'])
"""

from urllib.parse import urlparse
from typing import Any, Dict, List, Optional
from .constants import SECURE_PROTOCOLS, CONDITIONAL_PROTOCOLS, DANGEROUS_PROTOCOLS
try:
    from .URL import URL
except ImportError:
    pass
import re
import datetime
import hashlib
import base64


class URLScanner:
    """
    Comprehensive URL security scanner that analyzes URLs for potential threats.
    
    This class performs multiple security checks including:
    - Protocol validation and security assessment
    - Domain extension analysis for suspicious TLDs
    - URL length evaluation
    - Special character analysis
    - IP address detection
    - Phishing keyword identification
    - Subdomain analysis
    - Port security assessment
    - Query parameter inspection
    - Shortened URL detection
    - URL hashing and encoding analysis
    
    Attributes:
        url (URL): The URL to be scanned
        url_parse (ParseResult): Parsed URL components
        domain (str): Extracted domain name
        path (str): URL path component
        query (str): Query string parameters
        fragment (str): URL fragment identifier
        scheme (str): URL protocol scheme
    """
    
    def __init__(self, url: URL):
        """
        Initialize the URL scanner with a target URL.
        
        Args:
            url (str): The URL to be analyzed. Will be stripped of leading/trailing whitespace.
            
        Note:
            The URL is parsed upon initialization and cached for performance optimization.
            Internal caching mechanisms prevent redundant calculations.
        """
        self.url = url.strip()
        self.url_parse = urlparse(self.url)
        self.domain = self.url_parse.netloc
        self.path = self.url_parse.path
        self.query = self.url_parse.query
        self.fragment = self.url_parse.fragment
        self.scheme = self.url_parse.scheme  # without colon
        
        # Cache for preventing redundant calculations
        self._cache = {}
        
        # Complete list of suspicious domain extensions
        # These TLDs are commonly associated with malicious activities
        self.SUSPICIOUS_EXTENSIONS = [
            '.top', '.xyz', '.tk', '.ml', '.ga', '.cf', '.click', 
            '.download', '.stream', '.work', '.date', '.men', '.loan',
            '.win', '.bid', '.trade', '.webcam', '.science', '.party',
            '.racing', '.accountant', '.review', '.cricket', '.gq',
            '.support', '.site', '.tech', '.online', '.store'
        ]
        
        # Phishing-related keywords commonly found in malicious URLs
        # These keywords attempt to deceive users into believing the URL is legitimate
        self.PHISHING_KEYWORDS = [
            'login', 'signin', 'verify', 'account', 'secure', 'update',
            'bank', 'paypal', 'amazon', 'apple', 'microsoft', 'google',
            'confirm', 'validate', 'authenticate', 'password', 'credential',
            'security', 'alert', 'warning', 'suspend', 'restricted',
            'unusual', 'activity', 'identity', '2fa', 'two-factor',
            'authentication', 'reset', 'recover', 'billing', 'payment',
            'invoice', 'statement', 'transaction', 'wallet', 'crypto',
            'blockchain', 'bitcoin', 'ethereum'
        ]
        
        # Standard/common port numbers used for port analysis
        self.COMMON_PORTS = [80, 443, 21, 22, 25, 53, 110, 143, 993, 995, 
                           3306, 5432, 6379, 27017, 8080, 8443]
        
        # Special characters monitored for suspicious patterns
        self.SPECIAL_CHARS = ['@', '-', '_', '.', '/', '?', '=', '&', '%', '+', '#', '~', '!', '$', '^', '*', '(', ')']
    
    # ============ Helper Methods ============
    
    def _find_all_occurrences(self, substring: str) -> List[int]:
        """
        Find all indices where a substring occurs in the URL.
        
        Uses caching to avoid redundant string searches and improve performance.
        
        Args:
            substring (str): The substring to search for in the URL
            
        Returns:
            List[int]: List of starting indices where the substring was found
            
        Note:
            Results are cached based on the searched substring to optimize
            repeated searches for the same pattern.
        """
        cache_key = f"find_{substring}"
        if cache_key in self._cache:
            return self._cache[cache_key]
        
        indices = []
        start = 0
        while True:
            index = self.url.find(substring, start)
            if index == -1:
                break
            indices.append(index)
            start = index + 1
        
        self._cache[cache_key] = indices
        return indices
    
    def _count_substring(self, substring: str) -> int:
        """
        Count the number of times a substring appears in the URL.
        
        Args:
            substring (str): The substring to count in the URL
            
        Returns:
            int: Number of occurrences of the substring
            
        Note:
            Utilizes _find_all_occurrences for efficient counting with caching.
        """
        return len(self._find_all_occurrences(substring))
    
    def _extract_domain_parts(self) -> List[str]:
        """
        Extract individual parts of the domain name.
        
        Splits the domain by periods to analyze subdomain structure.
        
        Returns:
            List[str]: List of domain components (e.g., ['www', 'example', 'com'])
            
        Example:
            For domain "sub.example.com", returns ['sub', 'example', 'com']
        """
        return self.domain.split('.')
    
    # ============ 1. Protocol Analysis ============
    
    def status_protocols(self) -> Dict[str, Any]:
        """
        Analyze the URL protocol scheme for security assessment.
        
        Categorizes protocols into secure, conditional, dangerous, or unknown.
        Unknown protocols are treated as unsafe by default.
        
        Returns:
            Dict containing:
            - scheme: The URL protocol scheme
            - is_secure: Whether the protocol is in SECURE_PROTOCOLS
            - is_conditional: Whether the protocol is in CONDITIONAL_PROTOCOLS
            - is_dangerous: Whether the protocol is in DANGEROUS_PROTOCOLS
            - is_unsafe: Whether the protocol is potentially unsafe
            - is_unknown: Whether the protocol is unrecognized
            - protocol_type: Classification of the protocol (WEB, FILE_TRANSFER, etc.)
            - recommended_protocols: List of secure protocol alternatives
            - security_score: Numerical security score (0-100)
            - status: Visual status indicator with emoji
        """
        scheme = self.scheme
        
        # Determine protocol status
        is_secure = scheme in SECURE_PROTOCOLS
        is_conditional = scheme in CONDITIONAL_PROTOCOLS
        is_dangerous = scheme in DANGEROUS_PROTOCOLS
        is_unknown = not (is_secure or is_conditional or is_dangerous)
        
        # Unknown protocols are treated as dangerous by default
        is_unsafe = is_dangerous or is_unknown or scheme == ''
        
        return {
            "scheme": scheme if scheme else "NO_PROTOCOL",
            "is_secure": is_secure,
            "is_conditional": is_conditional,
            "is_dangerous": is_dangerous,
            "is_unsafe": is_unsafe,
            "is_unknown": is_unknown,
            "protocol_type": self._get_protocol_type(scheme),
            "recommended_protocols": list(SECURE_PROTOCOLS),
            "security_score": self._calculate_protocol_score(scheme),
            "status": self._get_protocol_status(scheme)
        }
    
    def _get_protocol_type(self, scheme: str) -> str:
        """
        Classify the protocol into functional categories.
        
        Args:
            scheme (str): The URL protocol scheme
            
        Returns:
            str: Protocol category (WEB, FILE_TRANSFER, EMAIL, WEBSOCKET, 
                 REMOTE_ACCESS, COMMUNICATION, or UNKNOWN)
        """
        if scheme in ['http', 'https']:
            return 'WEB'
        elif scheme in ['ftp', 'ftps', 'sftp']:
            return 'FILE_TRANSFER'
        elif scheme in ['mailto', 'smtp', 'pop3', 'imap']:
            return 'EMAIL'
        elif scheme in ['ws', 'wss']:
            return 'WEBSOCKET'
        elif scheme in ['telnet', 'ssh']:
            return 'REMOTE_ACCESS'
        elif scheme in ['skype', 'whatsapp', 'facetime', 'tel', 'sms']:
            return 'COMMUNICATION'
        else:
            return 'UNKNOWN'
    
    def _calculate_protocol_score(self, scheme: str) -> int:
        """
        Assign a numerical security score to the protocol (0-100).
        
        Scoring scale:
        - Secure protocols: 100
        - Conditional protocols: 50
        - Dangerous protocols: 10
        - Unknown protocols: 0
        
        Args:
            scheme (str): The URL protocol scheme
            
        Returns:
            int: Security score from 0 (most dangerous) to 100 (most secure)
        """
        if scheme in SECURE_PROTOCOLS:
            return 100
        elif scheme in CONDITIONAL_PROTOCOLS:
            return 50
        elif scheme in DANGEROUS_PROTOCOLS:
            return 10
        else:
            return 0
    
    def _get_protocol_status(self, scheme: str) -> str:
        """
        Generate a visual status indicator with emoji for the protocol.
        
        Args:
            scheme (str): The URL protocol scheme
            
        Returns:
            str: Visual status with emoji indicator
                - ✅ SECURE
                - ⚠️ CONDITIONAL
                - 🚫 DANGEROUS
                - ❌ UNKNOWN/UNSAFE
        """
        if scheme in SECURE_PROTOCOLS:
            return "✅ SECURE"
        elif scheme in CONDITIONAL_PROTOCOLS:
            return "⚠️ CONDITIONAL"
        elif scheme in DANGEROUS_PROTOCOLS:
            return "🚫 DANGEROUS"
        else:
            return "❌ UNKNOWN/UNSAFE"
    
    # ============ 2. Suspicious Domain Extensions Analysis ============
    
    def status_domain_extensions(self) -> Dict[str, Any]:
        """
        Analyze domain for suspicious TLDs (Top-Level Domains).
        
        Checks the domain against a list of known suspicious extensions
        commonly associated with phishing and malware sites.
        
        Returns:
            Dict containing:
            - extensions: Detailed analysis of each suspicious extension
            - suspicious_found: List of suspicious extensions found
            - has_suspicious_extension: Whether any suspicious extension was detected
            - domain_parts: Individual parts of the domain
            - is_ip: Whether the domain is an IP address
            - domain_length: Total length of the domain string
        """
        result = {}
        found_suspicious = []
        
        for ext in self.SUSPICIOUS_EXTENSIONS:
            indices = self._find_all_occurrences(ext)
            exists = len(indices) > 0
            result[ext[1:]] = {
                "frequency": len(indices),
                "indices": indices,
                "exists": exists
            }
            if exists:
                found_suspicious.append(ext[1:])
        
        domain_parts = self._extract_domain_parts()
        
        return {
            "extensions": result,
            "suspicious_found": found_suspicious,
            "has_suspicious_extension": len(found_suspicious) > 0,
            "domain_parts": domain_parts,
            "is_ip": self._is_ip_address(),
            "domain_length": len(self.domain)
        }
    
    # ============ 3. URL Length Analysis ============
    
    def status_length(self) -> Dict[str, Any]:
        """
        Analyze URL length for suspicious patterns.
        
        Long URLs are often used to hide malicious content or parameters.
        Different length thresholds indicate increasing risk levels.
        
        Returns:
            Dict containing:
            - total_length: Total URL length in characters
            - path_length: Length of the path component
            - query_length: Length of the query string
            - domain_length: Length of the domain
            - is_suspicious: URL exceeds 100 characters
            - is_very_suspicious: URL exceeds 200 characters
            - is_extreme: URL exceeds 300 characters
            - length_score: Security score based on length (0-100)
            - recommendation: Text recommendation based on length
        """
        length = len(self.url)
        path_length = len(self.path)
        query_length = len(self.query)
        
        return {
            "total_length": length,
            "path_length": path_length,
            "query_length": query_length,
            "domain_length": len(self.domain),
            "is_suspicious": length > 100,
            "is_very_suspicious": length > 200,
            "is_extreme": length > 300,
            "length_score": self._calculate_length_score(length),
            "recommendation": self._get_length_recommendation(length)
        }
    
    def _calculate_length_score(self, length: int) -> int:
        """
        Calculate security score based on URL length.
        
        Scoring scale:
        - ≤50 characters: 100 (optimal)
        - ≤100 characters: 75 (acceptable)
        - ≤150 characters: 50 (moderate)
        - ≤200 characters: 25 (concerning)
        - >200 characters: 0 (dangerous)
        
        Args:
            length (int): URL length in characters
            
        Returns:
            int: Security score from 0 to 100
        """
        if length <= 50:
            return 100
        elif length <= 100:
            return 75
        elif length <= 150:
            return 50
        elif length <= 200:
            return 25
        else:
            return 0
    
    def _get_length_recommendation(self, length: int) -> str:
        """
        Generate a human-readable recommendation based on URL length.
        
        Args:
            length (int): URL length in characters
            
        Returns:
            str: Recommendation text in English
        """
        if length <= 50:
            return "Optimal length"
        elif length <= 100:
            return "Acceptable length"
        elif length <= 150:
            return "Relatively long - may be suspicious"
        elif length <= 200:
            return "Long length - high phishing probability"
        else:
            return "Very long length - highly suspicious"
    
    # ============ 4. Special Characters Analysis ============
    
    def status_special_chars(self) -> Dict[str, Any]:
        """
        Analyze special character usage in the URL.
        
        Excessive special characters can indicate obfuscation attempts
        or malicious encoding patterns.
        
        Returns:
            Dict containing:
            - chars: Count and existence for each special character
            - total_special_chars: Total number of special characters
            - special_char_ratio: Ratio of special chars to total URL length
            - rare_chars: Non-alphanumeric characters not in the standard list
            - has_rare_chars: Whether rare/unusual characters were found
            - is_suspicious: Whether special chars exceed 30% of URL
        """
        result = {}
        total_special = 0
        
        for char in self.SPECIAL_CHARS:
            count = self.url.count(char)
            if count > 0:
                total_special += count
            result[char] = {
                "count": count,
                "exists": count > 0
            }
        
        rare_chars = [c for c in self.url if c not in self.SPECIAL_CHARS and not c.isalnum()]
        
        return {
            "chars": result,
            "total_special_chars": total_special,
            "special_char_ratio": total_special / len(self.url) if len(self.url) > 0 else 0,
            "rare_chars": rare_chars,
            "has_rare_chars": len(rare_chars) > 0,
            "is_suspicious": total_special > len(self.url) * 0.3
        }
    
    # ============ 5. IP Address Analysis ============
    
    def _is_ip_address(self) -> bool:
        """
        Determine if the domain is actually an IP address.
        
        Uses regex pattern matching to identify IPv4 addresses.
        
        Returns:
            bool: True if the domain matches IP address pattern
        """
        ip_pattern = r'^(\d{1,3}\.){3}\d{1,3}$'
        return bool(re.match(ip_pattern, self.domain))
    
    def status_ip_address(self) -> Dict[str, Any]:
        """
        Analyze URL for embedded IP addresses.
        
        IP addresses in URLs are often used to bypass DNS-based security
        and can indicate malicious intent. Identifies both public and private IPs.
        
        Returns:
            Dict containing:
            - has_ip: Whether any IP addresses were found
            - ips_found: List of all IP addresses detected
            - private_ips: List of private/internal IP addresses
            - public_ips: List of public IP addresses
            - is_suspicious: Whether IP addresses are present
            - ip_count: Total number of IP addresses found
        """
        ip_pattern = r'\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b'
        ips = re.findall(ip_pattern, self.url)
        
        valid_ips = []
        for ip in ips:
            parts = ip.split('.')
            if all(0 <= int(part) <= 255 for part in parts):
                valid_ips.append(ip)
        
        private_ips = []
        public_ips = []
        for ip in valid_ips:
            if self._is_private_ip(ip):
                private_ips.append(ip)
            else:
                public_ips.append(ip)
        
        return {
            "has_ip": len(valid_ips) > 0,
            "ips_found": valid_ips,
            "private_ips": private_ips,
            "public_ips": public_ips,
            "is_suspicious": len(valid_ips) > 0,
            "ip_count": len(valid_ips)
        }
    
    def _is_private_ip(self, ip: str) -> bool:
        """
        Determine if an IP address belongs to a private/internal range.
        
        Checks against standard private IP ranges:
        - 10.0.0.0/8
        - 172.16.0.0/12
        - 192.168.0.0/16
        - 127.0.0.0/8 (loopback)
        
        Args:
            ip (str): IP address to check
            
        Returns:
            bool: True if the IP is in a private range
        """
        parts = list(map(int, ip.split('.')))
        if parts[0] == 10:
            return True
        if parts[0] == 172 and 16 <= parts[1] <= 31:
            return True
        if parts[0] == 192 and parts[1] == 168:
            return True
        if parts[0] == 127:
            return True
        return False
    
    # ============ 6. Phishing Keywords Analysis ============
    
    def status_phishing_keywords(self) -> Dict[str, Any]:
        """
        Analyze URL for phishing-related keywords.
        
        Detects keywords commonly used in phishing attacks to deceive users
        into believing they are visiting legitimate services.
        
        Returns:
            Dict containing:
            - found_keywords: List of detected phishing keywords
            - keyword_counts: Frequency of each keyword found
            - total_count: Total number of keyword matches
            - unique_keywords: Number of unique keywords found
            - categories: Keywords grouped by category (login_auth, security, etc.)
            - is_suspicious: Whether any keywords were found
            - severity: Severity level based on keyword count
        """
        url_lower = self.url.lower()
        found_keywords = []
        keyword_counts = {}
        
        for keyword in self.PHISHING_KEYWORDS:
            if keyword in url_lower:
                found_keywords.append(keyword)
                keyword_counts[keyword] = url_lower.count(keyword)
        
        categories = {
            "login_auth": ['login', 'signin', 'verify', 'authenticate', 'password', 'credential', '2fa', 'two-factor'],
            "security": ['security', 'alert', 'warning', 'suspend', 'restricted', 'unusual', 'activity'],
            "financial": ['bank', 'paypal', 'billing', 'payment', 'invoice', 'transaction', 'wallet', 'crypto'],
            "tech_brands": ['amazon', 'apple', 'microsoft', 'google'],
            "account": ['account', 'confirm', 'validate', 'identity', 'recover', 'reset']
        }
        
        found_categories = {}
        for cat, keywords in categories.items():
            found = [k for k in keywords if k in found_keywords]
            if found:
                found_categories[cat] = found
        
        return {
            "found_keywords": found_keywords,
            "keyword_counts": keyword_counts,
            "total_count": len(found_keywords),
            "unique_keywords": len(set(found_keywords)),
            "categories": found_categories,
            "is_suspicious": len(found_keywords) > 0,
            "severity": self._get_phishing_severity(len(found_keywords))
        }
    
    def _get_phishing_severity(self, count: int) -> str:
        """
        Determine phishing severity level based on keyword count.
        
        Severity levels:
        - ≥5 keywords: CRITICAL
        - ≥3 keywords: HIGH
        - ≥1 keywords: MEDIUM
        - 0 keywords: LOW
        
        Args:
            count (int): Number of phishing keywords found
            
        Returns:
            str: Severity level (CRITICAL, HIGH, MEDIUM, or LOW)
        """
        if count >= 5:
            return "CRITICAL"
        elif count >= 3:
            return "HIGH"
        elif count >= 1:
            return "MEDIUM"
        else:
            return "LOW"
    
    # ============ 7. Subdomain Analysis ============
    
    def status_subdomains(self) -> Dict[str, Any]:
        """
        Analyze subdomain structure for suspicious patterns.
        
        Excessive subdomains can be used to create deceptive URLs
        that appear legitimate at first glance.
        
        Returns:
            Dict containing:
            - subdomain_count: Number of subdomains detected
            - total_parts: Total number of domain parts
            - domain_parts: List of all domain components
            - is_suspicious: More than 4 domain parts
            - is_very_suspicious: More than 6 domain parts
            - has_www: Whether the domain starts with 'www'
            - risk_level: Risk assessment (LOW, MEDIUM, HIGH, CRITICAL)
        """
        domain_parts = self._extract_domain_parts()
        
        if len(domain_parts) > 1:
            common_tlds = ['com', 'org', 'net', 'uk', 'ir', 'de', 'fr', 'us', 'cn', 'io']
            if domain_parts[-1] in common_tlds:
                subdomain_count = len(domain_parts) - 2
            else:
                subdomain_count = len(domain_parts) - 1
        else:
            subdomain_count = 0
        
        return {
            "subdomain_count": max(0, subdomain_count),
            "total_parts": len(domain_parts),
            "domain_parts": domain_parts,
            "is_suspicious": len(domain_parts) > 4,
            "is_very_suspicious": len(domain_parts) > 6,
            "has_www": domain_parts[0] == 'www' if domain_parts else False,
            "risk_level": self._get_subdomain_risk(len(domain_parts))
        }
    
    def _get_subdomain_risk(self, count: int) -> str:
        """
        Assess risk level based on number of domain parts.
        
        Risk thresholds:
        - ≤3 parts: LOW risk
        - ≤5 parts: MEDIUM risk
        - ≤7 parts: HIGH risk
        - >7 parts: CRITICAL risk
        
        Args:
            count (int): Number of domain parts
            
        Returns:
            str: Risk level assessment
        """
        if count <= 3:
            return "LOW"
        elif count <= 5:
            return "MEDIUM"
        elif count <= 7:
            return "HIGH"
        else:
            return "CRITICAL"
    
    # ============ 8. HTTPS Security Analysis ============
    
    def status_https(self) -> Dict[str, Any]:
        """
        Analyze HTTPS usage and security level.
        
        HTTPS provides encrypted communication and is essential for
        secure web browsing. Non-HTTPS URLs are considered insecure.
        
        Returns:
            Dict containing:
            - uses_https: Whether HTTPS protocol is used
            - is_secure: Whether the connection is encrypted
            - protocol: The actual protocol in use
            - security_level: SECURE or INSECURE
            - should_upgrade: Whether the URL should use HTTPS instead
            - https_score: Security score (100 for HTTPS, 0 otherwise)
        """
        scheme = self.scheme
        
        return {
            "uses_https": scheme == 'https',
            "is_secure": scheme == 'https',
            "protocol": scheme,
            "security_level": "SECURE" if scheme == 'https' else "INSECURE",
            "should_upgrade": scheme != 'https',
            "https_score": 100 if scheme == 'https' else 0
        }
    
    # ============ 9. Port Analysis ============
    
    def status_port(self) -> Dict[str, Any]:
        """
        Analyze port number for security implications.
        
        Non-standard ports can be used to hide malicious services
        or bypass security controls.
        
        Returns:
            Dict containing:
            - port: The port number (or None if not specified)
            - is_common: Whether the port is in the common ports list
            - is_suspicious: Whether the port is uncommon/non-standard
            - is_standard: Whether the port is 80, 443, 21, or 22
            - port_type: The typical service for this port
            - risk_level: Risk assessment based on port type
        """
        port = self.url_parse.port
        
        if port is None:
            if self.scheme == 'https':
                port = 443
            elif self.scheme == 'http':
                port = 80
            else:
                port = -1
        
        is_common = port in self.COMMON_PORTS
        
        return {
            "port": port if port != -1 else None,
            "is_common": is_common,
            "is_suspicious": not is_common and port != -1,
            "is_standard": port in [80, 443, 21, 22],
            "port_type": self._get_port_type(port),
            "risk_level": "LOW" if is_common else "HIGH" if port != -1 else "UNKNOWN"
        }
    
    def _get_port_type(self, port: int) -> str:
        """
        Identify the typical service associated with a port number.
        
        Args:
            port (int): Port number to identify
            
        Returns:
            str: Service name (e.g., 'HTTP', 'HTTPS', 'SSH', 'MySQL') or 'UNKNOWN'
        """
        port_types = {
            80: 'HTTP',
            443: 'HTTPS',
            21: 'FTP',
            22: 'SSH',
            25: 'SMTP',
            53: 'DNS',
            110: 'POP3',
            143: 'IMAP',
            993: 'IMAPS',
            995: 'POP3S',
            3306: 'MySQL',
            5432: 'PostgreSQL',
            6379: 'Redis',
            27017: 'MongoDB',
            8080: 'HTTP-ALT',
            8443: 'HTTPS-ALT'
        }
        return port_types.get(port, 'UNKNOWN')
    
    # ============ 10. Query Parameters Analysis ============
    
    def status_query_params(self) -> Dict[str, Any]:
        """
        Analyze query parameters for potentially dangerous patterns.
        
        Some parameter names (like 'redirect', 'url', 'return') can be used
        for open redirect attacks or other malicious purposes.
        
        Returns:
            Dict containing:
            - has_params: Whether query parameters exist
            - param_count: Number of query parameters
            - params: List of parameter names
            - dangerous_params: List of potentially dangerous parameters found
            - has_dangerous_params: Whether dangerous parameters were detected
            - is_suspicious: Whether dangerous parameters exist
            - encoded_params: Analysis of encoded parameter patterns
        """
        params = self.query
        
        dangerous_params = ['redirect', 'url', 'return', 'next', 'dest', 'callback', 
                           'goto', 'target', 'forward', 'external', 'return_to',
                           'continue', 'success', 'failure']
        
        found_dangerous = []
        for param in dangerous_params:
            if param in params:
                found_dangerous.append(param)
        
        param_list = []
        if params:
            param_list = [p.split('=')[0] if '=' in p else p for p in params.split('&')]
        
        return {
            "has_params": len(params) > 0,
            "param_count": len(param_list),
            "params": param_list,
            "dangerous_params": found_dangerous,
            "has_dangerous_params": len(found_dangerous) > 0,
            "is_suspicious": len(found_dangerous) > 0,
            "encoded_params": self._check_encoded_params(params)
        }
    
    def _check_encoded_params(self, params: str) -> Dict[str, Any]:
        """
        Check for suspicious encoding patterns in query parameters.
        
        Detects URL encoding, double encoding, and other obfuscation techniques
        commonly used to hide malicious payloads.
        
        Args:
            params (str): Query parameter string
            
        Returns:
            Dict containing:
            - has_encoding: Whether encoding patterns were detected
            - encoding_patterns: List of detected encoding patterns
            - is_suspicious: Whether suspicious encoding was found
        """
        encoded_patterns = [
            r'%[0-9A-Fa-f]{2}',  # URL encoding
            r'[+]{2,}',          # Multiple plus signs
            r'[=]{2,}',          # Multiple equals signs
        ]
        
        found_encodings = []
        for pattern in encoded_patterns:
            if re.search(pattern, params):
                found_encodings.append(pattern)
        
        return {
            "has_encoding": len(found_encodings) > 0,
            "encoding_patterns": found_encodings,
            "is_suspicious": len(found_encodings) > 0
        }
    
    # ============ 11. Shortened URL Detection ============
    
    def status_shortened_url(self) -> Dict[str, Any]:
        """
        Detect if the URL is from a URL shortening service.
        
        Shortened URLs obscure the destination and are commonly used
        in phishing attacks to hide malicious domains.
        
        Returns:
            Dict containing:
            - is_shortened: Whether the URL is from a shortening service
            - matching_domains: List of matching shortening service domains
            - is_suspicious: Whether URL shortening was detected
        """
        short_domains = [
            'bit.ly', 'tinyurl.com', 'goo.gl', 'ow.ly', 'is.gd', 
            'buff.ly', 'adf.ly', 'shorte.st', 't.co', 'fb.me',
            'cutt.ly', 'short.link', 'v.gd', 'tiny.cc', 'url.cn',
            'bitly.com', 'shorturl.at', 'rb.gy', 'n9.cl', 'acortar.link'
        ]
        
        domain = self.domain.lower()
        is_shortened = any(short_domain in domain for short_domain in short_domains)
        
        return {
            "is_shortened": is_shortened,
            "matching_domains": [d for d in short_domains if d in domain],
            "is_suspicious": is_shortened
        }
    
    # ============ 12. URL Hashing and Encoding ============
    
    def status_url_hash(self) -> Dict[str, Any]:
        """
        Generate cryptographic hashes and encoding of the URL.
        
        Provides MD5, SHA-256 hashes and Base64 encoding for the URL,
        useful for threat intelligence sharing and database lookups.
        
        Returns:
            Dict containing:
            - md5: MD5 hash of the URL
            - sha256: SHA-256 hash of the URL
            - base64: Base64 encoded URL string
        """
        url_hash = hashlib.md5(self.url.encode()).hexdigest()
        url_sha256 = hashlib.sha256(self.url.encode()).hexdigest()
        
        return {
            "md5": url_hash,
            "sha256": url_sha256,
            "base64": base64.b64encode(self.url.encode()).decode()
        }
    
    # ============ 13. Domain Expiry Analysis ============
    
    def status_expiry(self) -> Dict[str, Any]:
        """
        Simulate domain registration and expiry analysis.
        
        Note: This is a simplified simulation. Real implementation would require
        WHOIS lookup or domain registration API integration.
        
        Returns:
            Dict containing:
            - registered_date: Simulated registration date
            - expiry_date: Simulated expiry date (365 days from now)
            - days_until_expiry: Days remaining until expiry
            - is_expired: Whether the domain has expired
            - is_soon_expiring: Whether the domain expires soon
        """
        today = datetime.datetime.now()
        expiry_date = today + datetime.timedelta(days=365)
        
        return {
            "registered_date": today.strftime("%Y-%m-%d"),
            "expiry_date": expiry_date.strftime("%Y-%m-%d"),
            "days_until_expiry": 365,
            "is_expired": False,
            "is_soon_expiring": False
        }
    
    # ============ 14. Overall Risk Calculation ============
    
    def calculate_overall_risk(self) -> Dict[str, Any]:
        """
        Calculate the overall risk score and level for the URL.
        
        Aggregates results from all security checks and computes
        a weighted risk score. Each risk factor contributes a specific
        score to the total.
        
        Risk level thresholds:
        - CRITICAL: ≥70 points (🔴)
        - HIGH: ≥50 points (🟠)
        - MEDIUM: ≥30 points (🟡)
        - LOW: <30 points (🟢)
        
        Returns:
            Dict containing:
            - score: Total risk score
            - level: Risk level (CRITICAL, HIGH, MEDIUM, LOW)
            - color: Visual indicator with emoji
            - factors: List of identified risk factors
            - details: Detailed breakdown of each risk factor
            - is_safe: Whether the URL is considered safe
            - total_checks: Number of checks performed
            - risky_checks: Number of failing checks
            - protocol_status: Protocol security status
        """
        risk_score = 0
        risk_factors = []
        risk_details = []
        
        # Determine protocol security status
        scheme = self.scheme
        is_protocol_secure = scheme in SECURE_PROTOCOLS
        is_protocol_conditional = scheme in CONDITIONAL_PROTOCOLS
        is_protocol_unsafe = not (is_protocol_secure or is_protocol_conditional) or scheme == ''
        
        # List of security checks with conditions and risk scores
        checks = [
            ("Unsafe protocol", is_protocol_unsafe, 25),        # Highest risk
            ("Suspicious domain", self.status_domain_extensions()['has_suspicious_extension'], 15),
            ("IP address detected", self.status_ip_address()['has_ip'], 25),
            ("Long URL", self.status_length()['is_suspicious'], 10),
            ("Phishing keywords", self.status_phishing_keywords()['is_suspicious'], 20),
            ("Excessive subdomains", self.status_subdomains()['is_suspicious'], 10),
            ("Unusual port", self.status_port()['is_suspicious'], 10),
            ("Dangerous parameters", self.status_query_params()['has_dangerous_params'], 15),
            ("Shortened URL", self.status_shortened_url()['is_suspicious'], 15),
            ("Excessive special characters", self.status_special_chars()['is_suspicious'], 5),
        ]
        
        for factor_name, condition, score in checks:
            if condition:
                risk_score += score
                risk_factors.append(factor_name)
                risk_details.append({
                    "factor": factor_name,
                    "score": score,
                    "status": "RISKY"
                })
        
        # Determine risk level with precise thresholds
        if risk_score >= 70:
            risk_level = "CRITICAL"
            color = "🔴 RED"
            is_safe = False
        elif risk_score >= 50:
            risk_level = "HIGH"
            color = "🟠 ORANGE"
            is_safe = False
        elif risk_score >= 30:
            risk_level = "MEDIUM"
            color = "🟡 YELLOW"
            is_safe = True
        else:
            risk_level = "LOW"
            color = "🟢 GREEN"
            is_safe = True
        
        return {
            "score": risk_score,
            "level": risk_level,
            "color": color,
            "factors": risk_factors,
            "details": risk_details,
            "is_safe": is_safe,
            "total_checks": len(checks),
            "risky_checks": len(risk_factors),
            "protocol_status": "🔒 SECURE" if is_protocol_secure else "⚠️ CONDITIONAL" if is_protocol_conditional else "🚫 UNSAFE"
        }
    
    # ============ 15. Complete URL Scan ============
    
    def scan_url(self) -> Dict[str, Any]:
        """
        Perform a complete security scan of the URL.
        
        Executes all available security checks and compiles results into
        a comprehensive report including:
        - URL component breakdown
        - All individual security checks
        - Overall risk assessment
        - Executive summary with recommendations
        
        Returns:
            Dict containing:
            - timestamp: ISO format scan timestamp
            - url: Original scanned URL
            - url_info: Parsed URL components
            - Individual analysis sections for each security check
            - OVERALL_RISK: Aggregated risk assessment
            - summary: Executive summary with recommendations
        """
        return {
            "timestamp": datetime.datetime.now().isoformat(),
            "url": self.url,
            "url_info": {
                "scheme": self.scheme,
                "domain": self.domain,
                "path": self.path,
                "query": self.query,
                "fragment": self.fragment
            },
            "PROTOCOLS": self.status_protocols(),
            "DOMAIN_EXTENSIONS": self.status_domain_extensions(),
            "LENGTH": self.status_length(),
            "SPECIAL_CHARS": self.status_special_chars(),
            "IP_ADDRESS": self.status_ip_address(),
            "PHISHING_KEYWORDS": self.status_phishing_keywords(),
            "SUBDOMAINS": self.status_subdomains(),
            "HTTPS": self.status_https(),
            "PORT": self.status_port(),
            "QUERY_PARAMS": self.status_query_params(),
            "SHORTENED_URL": self.status_shortened_url(),
            "URL_HASH": self.status_url_hash(),
            "EXPIRY": self.status_expiry(),
            "OVERALL_RISK": self.calculate_overall_risk(),
            "summary": self._generate_summary()
        }
    
    # ============ 16. Executive Summary ============
    
    def _generate_summary(self) -> Dict[str, Any]:
        """
        Generate an executive summary of the scan results.
        
        Provides a condensed version of the most critical findings
        and actionable recommendations.
        
        Returns:
            Dict containing:
            - risk_level: Overall risk classification
            - risk_score: Numerical risk score
            - is_safe: Safety determination
            - key_issues: Top 5 risk factors identified
            - total_issues: Total number of risk factors
            - recommendation: Human-readable safety recommendation
        """
        risk = self.calculate_overall_risk()
        
        return {
            "risk_level": risk['level'],
            "risk_score": risk['score'],
            "is_safe": risk['is_safe'],
            "key_issues": risk['factors'][:5],
            "total_issues": len(risk['factors']),
            "recommendation": self._get_recommendation(risk['level'])
        }
    
    def _get_recommendation(self, risk_level: str) -> str:
        """
        Generate a safety recommendation based on risk level.
        
        Args:
            risk_level (str): The assessed risk level
            
        Returns:
            str: Human-readable recommendation with emoji indicator
            
        Recommendations by level:
            CRITICAL: Do not visit the URL
            HIGH: Exercise extreme caution
            MEDIUM: Verify before visiting
            LOW: Generally safe but remain vigilant
        """
        recommendations = {
            "CRITICAL": "🚫 This URL is extremely dangerous. Do not visit under any circumstances!",
            "HIGH": "⚠️ This URL is high-risk. Exercise extreme caution.",
            "MEDIUM": "⚡ This URL has medium risk. Verify before visiting.",
            "LOW": "✅ This URL is relatively safe. However, remain cautious."
        }
        return recommendations.get(risk_level, "Unknown risk level")