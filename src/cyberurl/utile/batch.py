"""Batch processing functions."""

from typing import List, Dict, Any
from concurrent.futures import ThreadPoolExecutor, as_completed
from ..URL import URL
from ..request import Request


def batch_get(urls: List[str], max_workers: int = 5,
              return_errors: bool = False, **kwargs) -> Dict[str, Any]:
    """
    Send multiple GET requests in parallel.
    
    Args:
        urls: List of URLs
        max_workers: Maximum concurrent requests
        return_errors: Include errors in results
        **kwargs: Passed to fetch_url()
    
    Returns:
        Dict: {url: response_or_error}
    """
    results = {}
    
    def fetch_single(url):
        try:
            req = Request(URL(url))
            return url, req.fetch_url(**kwargs), None
        except Exception as e:
            return url, None, str(e)
    
    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        futures = {executor.submit(fetch_single, url): url for url in urls}
        
        for future in as_completed(futures):
            url, response, error = future.result()
            if error and not return_errors:
                continue
            results[url] = response if not error else error
    
    return results


def batch_head(urls: List[str], max_workers: int = 10, **kwargs) -> Dict[str, Any]:
    """Send multiple HEAD requests in parallel."""
    from .core import head
    
    results = {}
    
    def head_single(url):
        return url, head(url, **kwargs)
    
    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        futures = [executor.submit(head_single, url) for url in urls]
        for future in as_completed(futures):
            url, info = future.result()
            results[url] = info
    
    return results


def batch_validate(urls: List[str], max_workers: int = 5) -> Dict[str, bool]:
    """Validate multiple URLs in parallel."""
    from .security import is_url_alive
    
    results = {}
    
    def validate_single(url):
        return url, is_url_alive(url)
    
    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        futures = [executor.submit(validate_single, url) for url in urls]
        for future in as_completed(futures):
            url, alive = future.result()
            results[url] = alive
    
    return results