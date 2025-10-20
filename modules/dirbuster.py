import requests
import concurrent.futures
from typing import Dict, List
from tqdm import tqdm

def scan_dirs(url: str, wordlist: List[str] = None, threads: int = 10, timeout: int = 6) -> Dict:
    """
    Brute-force discover hidden directories and files
    """
    if wordlist is None:
        # Load default wordlist from file
        try:
            with open('wordlists/common_dirs.txt', 'r') as f:
                wordlist = [line.strip() for line in f if line.strip()]
        except FileNotFoundError:
            wordlist = ['admin', 'login', 'test', 'backup', 'uploads']
    
    # Ensure URL ends with /
    base_url = url.rstrip('/') + '/'
    
    discovered = []
    
    def check_path(path):
        try:
            test_url = base_url + path
            response = requests.get(test_url, timeout=timeout, verify=False, allow_redirects=False)
            
            # Consider 200, 301, 302, 403 as interesting responses
            if response.status_code in [200, 301, 302, 403]:
                return {
                    'path': path,
                    'url': test_url,
                    'status': response.status_code,
                    'size': len(response.content),
                    'redirect': response.headers.get('Location', '') if response.status_code in [301, 302] else ''
                }
        except:
            pass
        return None
    
    # Use threading for faster scanning
    with concurrent.futures.ThreadPoolExecutor(max_workers=threads) as executor:
        # Create progress bar
        with tqdm(total=len(wordlist), desc="Scanning directories") as pbar:
            futures = {executor.submit(check_path, path): path for path in wordlist}
            
            for future in concurrent.futures.as_completed(futures):
                result = future.result()
                if result:
                    discovered.append(result)
                pbar.update(1)
    
    # Sort by status code
    discovered.sort(key=lambda x: x['status'])
    
    return {
        'url': url,
        'directories_found': len(discovered),
        'total_tested': len(wordlist),
        'discovered': discovered,
        'wordlist_used': 'custom' if wordlist else 'default'
    }