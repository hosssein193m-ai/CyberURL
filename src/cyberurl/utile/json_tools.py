"""JSON handling functions."""

import json
from ..URL import URL
from .core import get, get2


def get_json(url: URL, *args, **kwargs) -> dict:
    """Send GET request and automatically parse JSON response."""
    response = get(url, *args, **kwargs)
    try:
        return response.json()
    except AttributeError:
        return json.loads(response.text)


def post_json(url: URL, data: dict, *args, **kwargs) -> dict:
    """Send POST request with JSON data and return parsed response."""
    response = get2(url, method="POST", json_data=data, *args, **kwargs)
    return response.json()


def put_json(url: URL, data: dict, *args, **kwargs) -> dict:
    """Send PUT request with JSON data and return parsed response."""
    response = get2(url, method="PUT", json_data=data, *args, **kwargs)
    return response.json()


def patch_json(url: URL, data: dict, *args, **kwargs) -> dict:
    """Send PATCH request with JSON data and return parsed response."""
    response = get2(url, method="PATCH", json_data=data, *args, **kwargs)
    return response.json()


def delete_json(url: URL, *args, **kwargs) -> dict:
    """Send DELETE request and return parsed JSON response."""
    response = get2(url, method="DELETE", *args, **kwargs)
    try:
        return response.json()
    except AttributeError:
        return json.loads(response.text)