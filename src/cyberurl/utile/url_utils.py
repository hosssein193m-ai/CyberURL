"""URL utility functions for comparison and analysis."""

from typing import Dict, Any
from urllib.parse import urljoin
from ..URL import URL
from .core import get2


def compare_domains(url1: URL, url2: URL) -> Dict[str, Any]:
    """Compare two URLs and return comprehensive domain information."""
    url1 = URL(url1) if not isinstance(url1, URL) else url1
    url2 = URL(url2) if not isinstance(url2, URL) else url2
    
    domain1 = url1.get_main_domain()
    domain2 = url2.get_main_domain()
    netloc1 = url1.url_parse.netloc
    netloc2 = url2.url_parse.netloc
    
    result = {
        'are_same': domain1 == domain2,
        'domain1': domain1,
        'domain2': domain2,
        'relationship': 'different',
        'details': {}
    }
    
    if domain1 == domain2:
        result['relationship'] = 'same'
        result['details'] = {
            'is_subdomain': netloc1 != domain1 or netloc2 != domain2,
            'subdomain_parts_1': netloc1.replace(f'.{domain1}', '').split('.') if netloc1 != domain1 else [],
            'subdomain_parts_2': netloc2.replace(f'.{domain2}', '').split('.') if netloc2 != domain2 else [],
            'main_domain': domain1
        }
    
    return result


def calculate_url_similarity(url1: URL, url2: URL) -> float:
    """Calculate similarity score between two URLs (0-1)."""
    url1 = URL(url1) if not isinstance(url1, URL) else url1
    url2 = URL(url2) if not isinstance(url2, URL) else url2
    
    score = 0
    if url1.get_protocol() == url2.get_protocol():
        score += 0.2
    if url1.get_main_domain() == url2.get_main_domain():
        score += 0.3
    if url1.url_parse.path == url2.url_parse.path:
        score += 0.3
    if url1.url_parse.query == url2.url_parse.query:
        score += 0.1
    if url1.url_parse.fragment == url2.url_parse.fragment:
        score += 0.1
    return score


def compare_urls(url1: URL, url2: URL, deep: bool = True) -> Dict[str, Any]:
    """Comprehensive URL comparison."""
    url1 = URL(url1) if not isinstance(url1, URL) else url1
    url2 = URL(url2) if not isinstance(url2, URL) else url2
    
    result = {
        'same_protocol': url1.get_protocol() == url2.get_protocol(),
        'same_domain': url1.get_main_domain() == url2.get_main_domain(),
        'same_path': url1.url_parse.path == url2.url_parse.path,
        'same_query': url1.url_parse.query == url2.url_parse.query,
        'same_fragment': url1.url_parse.fragment == url2.url_parse.fragment,
    }
    
    result['identical'] = all([
        result['same_protocol'],
        result['same_domain'],
        result['same_path'],
        result['same_query'],
        result['same_fragment']
    ])
    
    if deep:
        result['details'] = {
            'url1_components': url1.get_components(),
            'url2_components': url2.get_components(),
            'similarity_score': calculate_url_similarity(url1, url2)
        }
    
    return result


def get_redirect_chain(url: URL, max_redirects: int = 10) -> Dict[str, Any]:
    """Follow redirect chain and return all intermediate URLs."""
    chain = []
    current_url = str(url)
    status_codes = []
    
    for i in range(max_redirects + 1):
        try:
            response = get2(current_url, allow_redirects=False, timeout=10)
            status_codes.append(response.status_code)
            chain.append(current_url)
            
            if response.status_code in (301, 302, 303, 307, 308):
                location = response.headers.get('Location')
                if not location:
                    break
                if location.startswith('/'):
                    current_url = urljoin(current_url, location)
                else:
                    current_url = location
            else:
                chain.append(response.url if hasattr(response, 'url') else current_url)
                break
                
        except Exception as e:
            return {
                'chain': chain,
                'error': str(e),
                'status_codes': status_codes,
                'final_url': current_url
            }
    
    return {
        'chain': chain,
        'status_codes': status_codes,
        'final_url': current_url if chain else str(url),
        'redirect_count': len(chain) - 1
    }


def normalize_url(url: str) -> str:
    """Normalize a URL (remove trailing slash, lowercase domain)."""
    from urllib.parse import urlparse, urlunparse
    parsed = urlparse(url)
    netloc = parsed.netloc.lower()
    path = parsed.path.rstrip('/')
    return urlunparse((parsed.scheme, netloc, path, parsed.params, parsed.query, parsed.fragment))