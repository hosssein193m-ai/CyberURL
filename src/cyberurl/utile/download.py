"""Download-related functions."""
import os
import hashlib
from typing import List
from urllib.parse import unquote
from concurrent.futures import ThreadPoolExecutor
from ..URL import URL
from ..request import Request


def save_url(url: URL, name_file: str, size: int = 8192) -> bool:
    """Download a file using streaming."""
    try:
        with Request(url).fetch_url(stream=True) as r:
            r.raise_for_status()
            with open(name_file, "wb") as f:
                for chunk in r.iter_content(chunk_size=size):
                    if chunk:
                        f.write(chunk)
        return True
    except Exception as e:
        print(e)
        return False


def download_file(url: URL, filename: str = None, chunk_size: int = 8192,
                  progress: bool = False, **kwargs) -> str:
    """Download a file with progress bar support."""
    if not filename:
        filename = unquote(os.path.basename(URL(url).path_url2()[-1]))
        if not filename:
            filename = "download"
    
    req = Request(url)
    response = req.fetch_url(stream=True, **kwargs)
    total_size = int(response.headers.get('content-length', 0))
    
    with open(filename, 'wb') as f:
        if progress:
            try:
                from tqdm import tqdm
                with tqdm(total=total_size, unit='B', unit_scale=True) as pbar:
                    for chunk in response.iter_content(chunk_size=chunk_size):
                        if chunk:
                            f.write(chunk)
                            pbar.update(len(chunk))
            except ImportError:
                for chunk in response.iter_content(chunk_size=chunk_size):
                    if chunk:
                        f.write(chunk)
        else:
            for chunk in response.iter_content(chunk_size=chunk_size):
                if chunk:
                    f.write(chunk)
    return filename


def stream_url(url: URL, callback: callable, chunk_size: int = 8192, **kwargs):
    """Stream URL content and process each chunk with a callback."""
    req = Request(url)
    response = req.fetch_url(stream=True, **kwargs)
    for chunk in response.iter_content(chunk_size=chunk_size):
        if chunk:
            callback(chunk)


def download_batch(urls: List[str], dest_dir: str = ".", max_workers: int = 3, **kwargs) -> List[str]:
    """Download multiple files in parallel."""
    os.makedirs(dest_dir, exist_ok=True)
    downloaded = []
    
    def download_one(url):
        try:
            filename = os.path.join(dest_dir, unquote(os.path.basename(URL(url).path_url2()[-1])))
            if not filename or filename == dest_dir:
                filename = os.path.join(dest_dir, hashlib.md5(url.encode()).hexdigest())
            return download_file(url, filename, **kwargs)
        except Exception as e:
            print(f"❌ Failed: {url} - {e}")
            return None
    
    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        results = executor.map(download_one, urls)
        downloaded = [r for r in results if r]
    return downloaded