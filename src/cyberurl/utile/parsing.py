"""URL parsing and analysis functions."""

from typing import Dict, Any, Optional
from urllib.parse import parse_qs
from ..URL import URL


def get_url_info(url: str, key: Optional[str] = None) -> Dict[str, Any] | Any:
    """Get comprehensive information about a URL."""
    url_obj = URL(url)
    info = {
        "url": url_obj.normalize(),
        "address": url_obj.address(),
        "protocol": url_obj.get_protocol(),
        "scheme": url_obj.url_parse.scheme,
        "netloc": url_obj.url_parse.netloc,
        "path": url_obj.url_parse.path,
        "params": url_obj.url_parse.params,
        "query": url_obj.url_parse.query,
        "fragment": url_obj.url_parse.fragment,
        "tld": url_obj.get_tld(),
        "path_parts": url_obj.path_url2(),
        "extension": url_obj.get_extension(),
        "base_url": url_obj.get_base_url(),
        "components": url_obj.get_components(),
        "is_www": url_obj.is_www(),
        "is_valid": url_obj.is_valid(),
        "is_secure": url_obj.is_secure(),
        "validate_url": url_obj.validate_url()
    }
    return info if key is None else info.get(key)


def get_url_stats(url: str) -> Dict[str, Any]:
    """Retrieve statistical information from URL."""
    url_obj = URL(url)
    parsed = url_obj.url_parse
    query_params = parse_qs(parsed.query)
    path_parts = url_obj.path_url2()
    
    return {
        "length": len(url),
        "path_depth": len(path_parts),
        "params_count": len(query_params),
        "is_secure": url_obj.is_secure(),
        "is_valid": url_obj.is_valid(),
        "is_www": url_obj.is_www(),
        "has_fragment": bool(parsed.fragment),
        "has_protocol": bool(parsed.scheme),
        "has_domain": bool(parsed.netloc),
        "has_path": bool(parsed.path and parsed.path != '/'),
        "has_query": bool(parsed.query),
        "tld": url_obj.get_tld(),
        "extension": url_obj.get_extension(),
    }