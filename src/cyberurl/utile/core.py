"""Core HTTP request functions."""

from typing import Union, Dict, Any, List
from ..URL import URL
from ..request import Request
import requests


def get(url: str | URL, *args, **kwargs) -> Union[requests.Response, Any]:
    """Send a GET request to the specified URL."""
    if isinstance(url, URL):
        url_obj = url
    else:
        url_obj = URL(url)
    req = Request(url_obj)
    return req.fetch_url(*args, **kwargs)


def get2(url: str | URL, *args, **kwargs) -> Union[requests.Response, Any]:
    """Send a customizable HTTP request."""
    if isinstance(url, URL):
        url_obj = url
    else:
        url_obj = URL(url)
    req = Request(url_obj)
    return req.execute_request(*args, **kwargs)


def head(url: URL, **kwargs) -> Dict[str, Any]:
    """Send HEAD request to check URL status."""
    req = Request(url)
    try:
        response = req.execute_request(method="HEAD", **kwargs)
        return {
            'status': response.status_code,
            'exists': 200 <= response.status_code < 400,
            'content_type': response.headers.get('content-type'),
            'content_length': response.headers.get('content-length'),
            'last_modified': response.headers.get('last-modified'),
            'headers': dict(response.headers)
        }
    except Exception as e:
        return {'status': None, 'exists': False, 'error': str(e)}


def get_urls(urls: list, func=get, *args, **kwargs):
    """Generator for fetching multiple URLs."""
    for url in urls:
        yield func(url, *args, **kwargs)


def smart_parse(url: URL, **kwargs) -> Dict[str, Any]:
    """Automatically detect and parse response content."""
    req = Request(url)
    response = req.fetch_url(**kwargs)
    
    content_type = response.headers.get('content-type', '').lower()
    result = {
        'type': 'text',
        'data': None,
        'headers': dict(response.headers),
        'status_code': response.status_code
    }
    
    if 'application/json' in content_type:
        result['type'] = 'json'
        result['data'] = response.json()
    elif 'text/html' in content_type:
        result['type'] = 'html'
        result['data'] = response.text
    elif 'application/xml' in content_type or 'text/xml' in content_type:
        result['type'] = 'xml'
        result['data'] = response.text
    elif 'image/' in content_type:
        result['type'] = 'binary'
        result['data'] = response.content
    else:
        result['data'] = response.text
    
    return result