"""Character encoding detection functions."""

import re
from typing import Optional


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
        meta_match = re.search(r'<meta[^>]+charset=["\']?([^"\'>]+)', html)
        if meta_match:
            encoding = meta_match.group(1).lower()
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


def detect_encoding_from_headers(headers: dict) -> Optional[str]:
    """Extract encoding from Content-Type header."""
    content_type = headers.get('content-type', '')
    if 'charset=' in content_type:
        charset = content_type.split('charset=')[-1].strip()
        return charset.strip('"\'')
    return None