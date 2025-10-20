import logging
from flask import Flask, request, jsonify
from modules import xss, sqli, dirbuster, headers

app = Flask(__name__)

# Basic logging
logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger(__name__)

@app.route("/", methods=["GET"])
def health():
    return jsonify({"status": "ok", "service": "scanner-backend"}), 200

def require_json_fields(data, required):
    if not isinstance(data, dict):
        return False, "JSON body must be an object"
    for r in required:
        if r not in data:
            return False, f"missing required field: {r}"
    return True, None

@app.route("/api/scan/xss", methods=["POST"])
def api_scan_xss():
    data = request.get_json(silent=True)
    ok, err = require_json_fields(data, ["url"])
    if not ok:
        return jsonify({"error": err}), 400
    payloads = data.get("payloads")
    timeout = data.get("timeout", 7)
    try:
        result = xss.scan_xss(data["url"], payloads=payloads, timeout=timeout)
        return jsonify(result), 200
    except Exception as e:
        logger.exception("xss scan failed")
        return jsonify({"error": str(e)}), 500

@app.route("/api/scan/sqli", methods=["POST"])
def api_scan_sqli():
    data = request.get_json(silent=True)
    ok, err = require_json_fields(data, ["url"])
    if not ok:
        return jsonify({"error": err}), 400
    payloads = data.get("payloads")
    timeout = data.get("timeout", 7)
    try:
        result = sqli.scan_sqli(data["url"], payloads=payloads, timeout=timeout)
        return jsonify(result), 200
    except Exception as e:
        logger.exception("sqli scan failed")
        return jsonify({"error": str(e)}), 500

@app.route("/api/scan/dirbuster", methods=["POST"])
def api_scan_dirbuster():
    data = request.get_json(silent=True)
    ok, err = require_json_fields(data, ["url"])
    if not ok:
        return jsonify({"error": err}), 400
    wordlist = data.get("wordlist")
    threads = data.get("threads", 10)
    timeout = data.get("timeout", 6)
    try:
        result = dirbuster.scan_dirs(data["url"], wordlist=wordlist, threads=threads, timeout=timeout)
        return jsonify(result), 200
    except Exception as e:
        logger.exception("dirbuster scan failed")
        return jsonify({"error": str(e)}), 500

@app.route("/api/analyze/headers", methods=["POST"])
def api_analyze_headers():
    data = request.get_json(silent=True)
    ok, err = require_json_fields(data, ["url"])
    if not ok:
        return jsonify({"error": err}), 400
    timeout = data.get("timeout", 6)
    try:
        result = headers.analyze_headers(data["url"], timeout=timeout)
        return jsonify(result), 200
    except Exception as e:
        logger.exception("headers analysis failed")
        return jsonify({"error": str(e)}), 500

@app.route("/api/scan/full", methods=["POST"])
def api_scan_full():
    """Run all security scans on a target URL"""
    data = request.get_json(silent=True)
    ok, err = require_json_fields(data, ["url"])
    if not ok:
        return jsonify({"error": err}), 400
    
    timeout = data.get("timeout", 10)
    threads = data.get("threads", 5)
    
    try:
        results = {}
        
        # Run headers analysis
        logger.info("Starting headers analysis...")
        results['headers'] = headers.analyze_headers(data["url"], timeout=timeout)
        
        # Run directory busting
        logger.info("Starting directory busting...")
        results['dirbuster'] = dirbuster.scan_dirs(data["url"], threads=threads, timeout=timeout)
        
        # Run XSS scan
        logger.info("Starting XSS scan...")
        results['xss'] = xss.scan_xss(data["url"], timeout=timeout)
        
        # Run SQLi scan
        logger.info("Starting SQL injection scan...")
        results['sqli'] = sqli.scan_sqli(data["url"], timeout=timeout)
        
        # Calculate overall security score
        security_score = calculate_security_score(results)
        results['overall_security_score'] = security_score
        
        return jsonify(results), 200
        
    except Exception as e:
        logger.exception("Full scan failed")
        return jsonify({"error": str(e)}), 500

def calculate_security_score(results):
    """Calculate an overall security score from scan results"""
    score = 100
    
    # Deduct for missing security headers
    if 'headers' in results and 'security_score' in results['headers']:
        score = min(score, results['headers']['security_score'])
    
    # Deduct for found vulnerabilities
    if 'xss' in results and results['xss']['vulnerabilities_found'] > 0:
        score -= 20
    
    if 'sqli' in results and results['sqli']['vulnerabilities_found'] > 0:
        score -= 30
    
    # Deduct for sensitive directories found
    if 'dirbuster' in results:
        sensitive_dirs = ['admin', 'backup', 'config', '.git', '.env']
        found_sensitive = any(
            any(sensitive in item['path'] for sensitive in sensitive_dirs)
            for item in results['dirbuster']['discovered']
        )
        if found_sensitive:
            score -= 10
    
    return max(0, round(score, 1))

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=True)
