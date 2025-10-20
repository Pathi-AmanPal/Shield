import requests
from typing import Dict, List

def analyze_headers(url: str, timeout: int = 6) -> Dict:
    """
    Analyze HTTP headers for security best practices
    """
    try:
        response = requests.get(url, timeout=timeout, verify=False)
        headers = response.headers
        
        security_headers = {
            'Content-Security-Policy': {
                'present': 'Content-Security-Policy' in headers,
                'value': headers.get('Content-Security-Policy', 'Missing'),
                'risk': 'high'
            },
            'X-Frame-Options': {
                'present': 'X-Frame-Options' in headers,
                'value': headers.get('X-Frame-Options', 'Missing'),
                'risk': 'high'
            },
            'X-Content-Type-Options': {
                'present': 'X-Content-Type-Options' in headers,
                'value': headers.get('X-Content-Type-Options', 'Missing'),
                'risk': 'medium'
            },
            'Strict-Transport-Security': {
                'present': 'Strict-Transport-Security' in headers,
                'value': headers.get('Strict-Transport-Security', 'Missing'),
                'risk': 'high'
            },
            'X-XSS-Protection': {
                'present': 'X-XSS-Protection' in headers,
                'value': headers.get('X-XSS-Protection', 'Missing'),
                'risk': 'medium'
            }
        }
        
        # Calculate security score
        total_headers = len(security_headers)
        present_headers = sum(1 for header in security_headers.values() if header['present'])
        security_score = (present_headers / total_headers) * 100
        
        return {
            'url': url,
            'status_code': response.status_code,
            'security_score': round(security_score, 2),
            'headers_analyzed': security_headers,
            'all_headers': dict(headers)
        }
        
    except requests.exceptions.RequestException as e:
        return {
            'error': f'Request failed: {str(e)}',
            'url': url
        }