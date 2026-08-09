"""WHOIS domain information functions."""

import datetime
from typing import Dict, Any
from ..URL import URL


def get_domain_age(url: URL) -> Dict[str, Any]:
    """
    Estimate domain age using WHOIS.
    
    Requires: pip install python-whois
    """
    try:
        import whois
        domain = url.get_main_domain()
        w = whois.whois(domain)
        
        if w.creation_date:
            if isinstance(w.creation_date, list):
                creation_date = w.creation_date[0]
            else:
                creation_date = w.creation_date
            
            age = (datetime.datetime.now() - creation_date).days
            return {
                'domain': domain,
                'creation_date': str(creation_date),
                'expiration_date': str(w.expiration_date) if w.expiration_date else None,
                'age_days': age,
                'is_young': age < 30,
                'registrar': w.registrar,
                'name_servers': w.name_servers if hasattr(w, 'name_servers') else None
            }
    except ImportError:
        return {"error": "This feature requires python-whois"}
    except Exception as e:
        return {'error': f'WHOIS lookup failed: {str(e)}'}
    return {'error': 'No WHOIS data available'}


def check_domain_availability(domain: str) -> bool:
    """
    Check if a domain is available (simplified).
    Requires: pip install python-whois
    """
    try:
        import whois
        w = whois.whois(domain)
        return w.creation_date is None
    except:
        return True