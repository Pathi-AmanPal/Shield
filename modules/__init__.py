"""
Security Scanner Modules
"""

from . import xss
from . import sqli
from . import dirbuster
from . import headers

# Make functions easily accessible
from .xss import scan_xss
from .sqli import scan_sqli
from .dirbuster import scan_dirs
from .headers import analyze_headers

__all__ = [
    'xss',
    'sqli', 
    'dirbuster',
    'headers',
    'scan_xss',
    'scan_sqli',
    'scan_dirs',
    'analyze_headers'
]