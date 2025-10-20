import requests
import time
from typing import Dict, List

def scan_sqli(url: str, payloads: List[str] = None, timeout: int = 7) -> Dict:
    """
    Scan for SQL injection vulnerabilities using time-based and error-based detection
    """
    if payloads is None:
        # Load default payloads from file
        try:
            with open('payloads/sqli.txt', 'r') as f:
                payloads = [line.strip() for line in f if line.strip()]
        except FileNotFoundError:
            payloads = ["' OR '1'='1", "' UNION SELECT 1,2,3--"]
    
    vulnerabilities = []
    tested_payloads = []
    
    for payload in payloads[:8]:  # Test first 8 payloads for demo
        try:
            # Test in URL parameters
            if '?' in url:
                test_url = f"{url}{payload}"
            else:
                test_url = f"{url}?id={payload}"
            
            start_time = time.time()
            response = requests.get(test_url, timeout=timeout, verify=False)
            response_time = time.time() - start_time
            
            tested_payloads.append(payload)
            
            # Check for time-based SQL injection
            if response_time > 5:  # If response takes more than 5 seconds
                vulnerabilities.append({
                    'type': 'Time-based SQL Injection',
                    'payload': payload,
                    'location': 'URL parameter',
                    'confidence': 'medium',
                    'evidence': f'Delayed response: {response_time:.2f} seconds'
                })
            
            # Check for error-based SQL injection
            error_indicators = [
                'sql syntax',
                'mysql_fetch',
                'ora-',
                'microsoft odbc',
                'postgresql',
                'sqlite',
                'warning: mysql',
                'unclosed quotation mark'
            ]
            
            response_lower = response.text.lower()
            for error in error_indicators:
                if error in response_lower:
                    vulnerabilities.append({
                        'type': 'Error-based SQL Injection',
                        'payload': payload,
                        'location': 'URL parameter', 
                        'confidence': 'high',
                        'evidence': f'Database error found: {error}'
                    })
                    break
            
            # Check for boolean-based differences
            if "login" in response.text.lower() or "welcome" in response.text.lower():
                vulnerabilities.append({
                    'type': 'Boolean-based SQL Injection',
                    'payload': payload,
                    'location': 'URL parameter',
                    'confidence': 'low',
                    'evidence': 'Content change detected (login/welcome message)'
                })
            
            time.sleep(1)  # Be polite to the server
            
        except requests.exceptions.Timeout:
            vulnerabilities.append({
                'type': 'Potential Time-based SQL Injection',
                'payload': payload,
                'location': 'URL parameter',
                'confidence': 'medium',
                'evidence': 'Request timed out'
            })
            tested_payloads.append(payload)
        except Exception as e:
            tested_payloads.append(f"{payload} (ERROR: {str(e)})")
    
    return {
        'url': url,
        'vulnerabilities_found': len(vulnerabilities),
        'payloads_tested': len(tested_payloads),
        'vulnerabilities': vulnerabilities,
        'tested_payloads': tested_payloads
    }