"""URL shortcut management functions."""

import os
import json
import datetime
from typing import List, Dict
from ..URL import URL


def create_shortcut(url: URL, name: str, save_dir: str = ".shortcuts") -> str:
    """Create a named shortcut for a URL."""
    os.makedirs(save_dir, exist_ok=True)
    shortcut_file = os.path.join(save_dir, f"{name}.json")
    
    shortcut = {
        'name': name,
        'url': str(url),
        'created': str(datetime.datetime.now()),
        'domain': url.get_main_domain()
    }
    
    with open(shortcut_file, 'w') as f:
        json.dump(shortcut, f, indent=2)
    
    return shortcut_file


def list_shortcuts(save_dir: str = ".shortcuts") -> List[Dict]:
    """List all saved shortcuts."""
    shortcuts = []
    if not os.path.exists(save_dir):
        return shortcuts
    
    for file in os.listdir(save_dir):
        if file.endswith('.json'):
            with open(os.path.join(save_dir, file), 'r') as f:
                shortcuts.append(json.load(f))
    
    return shortcuts


def get_shortcut(name: str, save_dir: str = ".shortcuts") -> Dict:
    """Get a specific shortcut by name."""
    shortcut_file = os.path.join(save_dir, f"{name}.json")
    if os.path.exists(shortcut_file):
        with open(shortcut_file, 'r') as f:
            return json.load(f)
    return None


def delete_shortcut(name: str, save_dir: str = ".shortcuts") -> bool:
    """Delete a shortcut by name."""
    shortcut_file = os.path.join(save_dir, f"{name}.json")
    if os.path.exists(shortcut_file):
        os.remove(shortcut_file)
        return True
    return False