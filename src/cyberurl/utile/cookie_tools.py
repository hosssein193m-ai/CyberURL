"""Cookie handling functions."""

from ..URL import URL
from ..Cookie import Cookie
from .core import get


def cookie_url(value) -> Cookie:
    """
    Create a Cookie object from various input types.
    
    Args:
        value: URL, Cookie, Response, dict, str, or list
    """
    if isinstance(value, str) and (value.startswith('http://') or value.startswith('https://')):
        url_obj = URL(value)
        return Cookie(url_obj)
    return Cookie(value)


def get_cookies_from_url(url: URL) -> dict:
    """Extract cookies from a URL by making a request."""
    cookie_obj = cookie_url(url)
    return cookie_obj.to_dict()


def cookies_to_string(cookies: dict) -> str:
    """Convert cookie dictionary to string format."""
    return '; '.join([f"{k}={v}" for k, v in cookies.items()])


def parse_cookie_header(header: str) -> dict:
    """Parse Set-Cookie header string."""
    cookie = Cookie(header)
    return cookie.to_dict()