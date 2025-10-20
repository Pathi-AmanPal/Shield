import requests
from bs4 import BeautifulSoup
import time
from typing import Dict, List

def scan_xss(url: str, payloads: List[str] = None, timeout: int = 7) -> Dict:
    """
    Scan for XSS vulnerabilities by injecting payloads and checking for reflection
    """
    if payloads is None:
        # Load default payloads from file
        try:
            with open('payloads/xss.txt', 'r') as f:
                payloads = [line.strip() for line in f if line.strip()]
        except FileNotFoundError:
            payloads = ["<script>alert('XSS')</script>", "<img src=x onerror=alert('XSS')>"]
    
    vulnerabilities = []
    tested_payloads = []
    
    for payload in payloads[:10]:  # Test first 10 payloads for demo
        try:
            # Test in URL parameters
            test_url = f"{url}?q={payload}" if '?' not in url else f"{url}&test={payload}"
            
            response = requests.get(test_url, timeout=timeout, verify=False)
            tested_payloads.append(payload)
            
            # Check if payload is reflected in response
            if payload in response.text:
                vulnerabilities.append({
                    'type': 'Reflected XSS',
                    'payload': payload,
                    'location': 'URL parameter',
                    'confidence': 'medium',
                    'evidence': f'Payload reflected in response (length: {len(response.text)})'
                })
            
            # Check in HTML forms (basic detection)
            soup = BeautifulSoup(response.text, 'html.parser')
            forms = soup.find_all('form')
            
            for form in forms:
                form_action = form.get('action', '')
                if payload in form_action or payload in str(form):
                    vulnerabilities.append({
                        'type': 'Potential XSS in form',
                        'payload': payload,
                        'location': 'HTML form',
                        'confidence': 'low',
                        'evidence': 'Payload found in form structure'
                    })
            
            time.sleep(0.5)  # Be polite to the server
            
        except Exception as e:
            tested_payloads.append(f"{payload} (ERROR: {str(e)})")
    
    return {
        'url': url,
        'vulnerabilities_found': len(vulnerabilities),
        'payloads_tested': len(tested_payloads),
        'vulnerabilities': vulnerabilities,
        'tested_payloads': tested_payloads
    }