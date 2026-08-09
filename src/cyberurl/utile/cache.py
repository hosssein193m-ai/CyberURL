"""Caching functions for HTTP requests."""

import os
import time
import hashlib
import json
from .core import get
from typing import Dict, Any


def cached_get(url: str, ttl: int = 300, cache_dir: str = ".cache", **kwargs):
    """
    GET request with local file caching.
    
    Args:
        url: Request URL
        ttl: Cache lifetime in seconds (default: 5 minutes)
        cache_dir: Directory for cache files
    """
    os.makedirs(cache_dir, exist_ok=True)
    cache_key = hashlib.md5(url.encode()).hexdigest()
    cache_file = os.path.join(cache_dir, cache_key)
    
    # Check cache
    if os.path.exists(cache_file):
        with open(cache_file, 'r') as f:
            cache_data = json.load(f)
            if time.time() - cache_data['timestamp'] < ttl:
                return cache_data['response']
    
    # Fetch fresh data
    response = get(url, **kwargs)
    
    # Save to cache
    cache_data = {
        'timestamp': time.time(),
        'response': response.text
    }
    with open(cache_file, 'w') as f:
        json.dump(cache_data, f)
    
    return response


def clear_cache(cache_dir: str = ".cache") -> int:
    """Clear all cached files."""
    if not os.path.exists(cache_dir):
        return 0
    
    count = 0
    for file in os.listdir(cache_dir):
        file_path = os.path.join(cache_dir, file)
        if os.path.isfile(file_path):
            os.remove(file_path)
            count += 1
    return count


def get_cache_stats(cache_dir: str = ".cache") -> Dict[str, Any]:
    """Get cache statistics."""
    if not os.path.exists(cache_dir):
        return {'total_files': 0, 'total_size': 0, 'files': []}
    
    files = []
    total_size = 0
    for file in os.listdir(cache_dir):
        file_path = os.path.join(cache_dir, file)
        if os.path.isfile(file_path):
            size = os.path.getsize(file_path)
            total_size += size
            files.append({
                'name': file,
                'size': size,
                'modified': os.path.getmtime(file_path)
            })
    
    return {
        'total_files': len(files),
        'total_size': total_size,
        'total_size_mb': total_size / (1024 * 1024),
        'files': files
    }