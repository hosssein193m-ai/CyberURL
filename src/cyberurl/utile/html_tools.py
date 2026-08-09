"""HTML parsing and extraction functions."""

from typing import List, Dict, Any
from urllib.parse import urljoin, urlparse
from html.parser import HTMLParser
from ..URL import URL
from .core import get
from bs4 import BeautifulSoup


def soup_url(url: str, parser: str = "html.parser", **kwargs):
    """Get BeautifulSoup from URL."""
    try:
        response = get(url, **kwargs)
        return BeautifulSoup(response.text, parser)
    except NameError:
        return "Need BeautifulSoup"


def extract_links(html: str, base_url: str = None,
                  filter_internal: bool = False) -> List[Dict[str, str]]:
    """Extract all links from HTML content."""
    class LinkExtractor(HTMLParser):
        def __init__(self):
            super().__init__()
            self.links = []
        def handle_starttag(self, tag, attrs):
            if tag in ('a', 'link', 'img', 'script'):
                for attr, value in attrs:
                    if attr == 'href' or (tag == 'img' and attr == 'src'):
                        self.links.append({
                            'tag': tag,
                            'attr': attr,
                            'url': value,
                            'text': '' if tag != 'a' else None
                        })
    
    parser = LinkExtractor()
    parser.feed(html)
    links = parser.links
    
    if base_url:
        for link in links:
            link['absolute_url'] = urljoin(base_url, link['url'])
            link['is_internal'] = urlparse(base_url).netloc == urlparse(link['absolute_url']).netloc
    
    if filter_internal and base_url:
        links = [l for l in links if l.get('is_internal', False)]
    
    return links


def get_url_metadata(url: URL, **kwargs) -> Dict[str, Any]:
    """Extract metadata from URL."""
    try:
        response = get(url, **kwargs)
        soup = BeautifulSoup(response.text, 'html.parser')
        
        metadata = {
            'title': soup.title.string if soup.title else None,
            'description': None,
            'og_title': None,
            'og_description': None,
            'og_image': None,
            'keywords': None,
            'canonical': None,
        }
        
        for meta in soup.find_all('meta'):
            if meta.get('name') == 'description':
                metadata['description'] = meta.get('content')
            elif meta.get('name') == 'keywords':
                metadata['keywords'] = meta.get('content')
            elif meta.get('property') == 'og:title':
                metadata['og_title'] = meta.get('content')
            elif meta.get('property') == 'og:description':
                metadata['og_description'] = meta.get('content')
            elif meta.get('property') == 'og:image':
                metadata['og_image'] = meta.get('content')
        
        canonical = soup.find('link', {'rel': 'canonical'})
        if canonical:
            metadata['canonical'] = canonical.get('href')
        
        return metadata
    except ImportError:
        return "Metadata extraction requires beautifulsoup4"


def get_page_links(url: URL, filter_pattern: str = None, **kwargs) -> List[str]:
    """Get all links from a page with optional regex filter."""
    soup = soup_url(url, **kwargs)
    links = [a.get('href') for a in soup.find_all('a', href=True)]
    
    if filter_pattern:
        import re
        pattern = re.compile(filter_pattern)
        links = [l for l in links if pattern.search(l)]
    
    return links