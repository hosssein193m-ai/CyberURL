"""Sitemap parsing functions."""

from typing import List, Union, Dict
from ..URL import URL
from .core import get


def parse_sitemap(sitemap_url: URL, **kwargs) -> Union[List[str], Dict]:
    """
    Parse XML sitemap and extract all URLs.
    
    Requires: pip install defusedxml
    """
    try:
        import defusedxml.ElementTree as ET
        response = get(sitemap_url, **kwargs)
        root = ET.fromstring(response.text)
        
        namespace = {'ns': 'http://www.sitemaps.org/schemas/sitemap/0.9'}
        urls = []
        
        for loc in root.findall('.//ns:loc', namespace):
            urls.append(loc.text)
        
        # Check if it's a sitemap index
        if not urls and root.find('.//ns:sitemap', namespace) is not None:
            for loc in root.findall('.//ns:sitemap/ns:loc', namespace):
                urls.extend(parse_sitemap(loc.text, **kwargs))
        
        return urls
    except Exception as e:
        return {'error': str(e)}


def parse_sitemap_index(sitemap_url: URL, **kwargs) -> List[str]:
    """Parse sitemap index and return list of sitemap URLs."""
    try:
        import defusedxml.ElementTree as ET
        response = get(sitemap_url, **kwargs)
        root = ET.fromstring(response.text)
        
        namespace = {'ns': 'http://www.sitemaps.org/schemas/sitemap/0.9'}
        return [loc.text for loc in root.findall('.//ns:loc', namespace)]
    except Exception as e:
        return []