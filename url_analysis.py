"""
URL Analysis Module - Updated for Flask API Integration
Analyzes URLs for phishing indicators with VirusTotal integration
"""

import re
import requests
import whois
from urllib.parse import urlparse
from datetime import datetime
from typing import Dict, Tuple

# ==============================
# VirusTotal API Configuration
# ==============================
VT_API_KEY = "c21dc609d174cdaade90a0de28c7666e93b0745872b8c803e0f04b8a1f66f8ae"
VT_URL_SCAN = "https://www.virustotal.com/api/v3/urls"


def check_with_virustotal(url: str) -> Tuple[bool, str, int]:
    """
    Check URL against VirusTotal database
    Returns: (is_malicious, message, malicious_count)
    """
    headers = {"x-apikey": VT_API_KEY}

    try:
        # Submit URL to VirusTotal
        response = requests.post(VT_URL_SCAN, headers=headers, data={"url": url}, timeout=10)

        if response.status_code != 200:
            return False, "VirusTotal check failed", 0

        scan_id = response.json()["data"]["id"]
        report_url = f"{VT_URL_SCAN}/{scan_id}"

        # Get analysis results
        result = requests.get(report_url, headers=headers, timeout=10).json()

        stats = result["data"]["attributes"]["last_analysis_stats"]
        malicious_count = stats.get("malicious", 0)
        suspicious_count = stats.get("suspicious", 0)

        if malicious_count > 0:
            return True, f"Flagged as malicious by {malicious_count} security vendors", malicious_count
        elif suspicious_count > 0:
            return True, f"Flagged as suspicious by {suspicious_count} security vendors", suspicious_count
        else:
            return False, "No threats detected by VirusTotal", 0

    except requests.Timeout:
        return False, "VirusTotal check timed out", 0
    except Exception as e:
        return False, f"VirusTotal error: {str(e)}", 0


# ==============================
# Heuristic Analysis Functions
# ==============================

def has_ip_address(url: str) -> bool:
    """Check if URL uses IP address instead of domain"""
    return bool(re.match(r"https?://(\d{1,3}\.){3}\d{1,3}", url))


def find_suspicious_keywords(url: str) -> list:
    """Detect suspicious keywords in URL"""
    keywords = [
        'login', 'verify', 'update', 'secure', 'account', 'banking',
        'signin', 'password', 'confirm', 'suspended', 'locked',
        'paypal', 'amazon', 'apple', 'microsoft', 'netflix'
    ]
    found = [kw for kw in keywords if kw in url.lower()]
    return found


def uses_at_symbol(url: str) -> bool:
    """Check for @ symbol (URL obfuscation technique)"""
    parsed = urlparse(url)
    return '@' in parsed.netloc


def is_https(url: str) -> bool:
    """Check if URL uses HTTPS"""
    return url.startswith('https://')


def count_subdomains(url: str) -> int:
    """Count number of subdomains"""
    domain = urlparse(url).netloc
    return domain.count('.')


def get_url_length(url: str) -> int:
    """Get URL length"""
    return len(url)


def check_domain_age(url: str) -> Tuple[bool, int]:
    """
    Check domain age
    Returns: (is_young, age_in_days)
    """
    try:
        domain = urlparse(url).netloc.replace('www.', '')
        w = whois.whois(domain)

        if w.creation_date:
            creation_date = w.creation_date[0] if isinstance(w.creation_date, list) else w.creation_date
            age_days = (datetime.now() - creation_date).days
            return age_days < 90, age_days
    except:
        pass

    return False, -1


def check_url_shortener(url: str) -> bool:
    """Check if URL uses URL shortener service"""
    shorteners = [
        'bit.ly', 'tinyurl.com', 'goo.gl', 't.co', 'ow.ly',
        'is.gd', 'buff.ly', 'adf.ly', 'bl.ink', 'lnkd.in'
    ]
    domain = urlparse(url).netloc.lower()
    return any(shortener in domain for shortener in shorteners)


def check_domain_typosquatting(url: str) -> list:
    """Check for common typosquatting of major brands"""
    typosquatting_patterns = {
        'google': ['g00gle', 'gooogle', 'googel', 'gogle'],
        'facebook': ['faceb00k', 'facebok', 'faceboook'],
        'microsoft': ['micros0ft', 'microsft', 'microsfot'],
        'paypal': ['paypai', 'paypa1', 'paypall'],
        'amazon': ['amaz0n', 'amazom', 'amazonn'],
    }

    domain = urlparse(url).netloc.lower()
    found_typos = []

    for brand, typos in typosquatting_patterns.items():
        for typo in typos:
            if typo in domain:
                found_typos.append(f"Possible typosquatting: {typo} (targeting {brand})")

    return found_typos


# ==============================
# Main Analysis Function (API)
# ==============================

def analyze_url_api(url: str) -> Dict:
    """
    Comprehensive URL analysis for API consumption
    Returns dictionary with analysis results
    """
    score = 0
    reasons = []
    warnings = []
    info = []

    # URL Length Check
    url_length = get_url_length(url)
    if url_length > 100:
        score += 1
        reasons.append(f"URL is unusually long ({url_length} characters)")

    # IP Address Check
    if has_ip_address(url):
        score += 3
        warnings.append("Uses raw IP address instead of domain name")
        reasons.append("Using IP addresses is common in phishing attacks")

    # Suspicious Keywords
    keywords = find_suspicious_keywords(url)
    if keywords:
        score += 2
        warnings.append(f"Contains suspicious keywords: {', '.join(keywords)}")
        reasons.append("Legitimate sites rarely use security-related keywords in URLs")

    # @ Symbol Check
    if uses_at_symbol(url):
        score += 2
        warnings.append("Uses '@' symbol (possible URL obfuscation)")
        reasons.append("The '@' symbol can hide the real destination")

    # HTTPS Check
    if not is_https(url):
        score += 1
        warnings.append("Does not use HTTPS encryption")
        info.append("While not always malicious, legitimate sites usually use HTTPS")

    # Subdomain Count
    subdomain_count = count_subdomains(url)
    if subdomain_count >= 4:
        score += 2
        warnings.append(f"Too many subdomains ({subdomain_count} levels)")
        reasons.append("Multiple subdomains can indicate phishing sites")

    # Domain Age
    domain_young, age_days = check_domain_age(url)
    if domain_young and age_days > 0:
        score += 2
        warnings.append(f"Domain is very new ({age_days} days old)")
        reasons.append("Phishing sites often use newly registered domains")
    elif age_days < 0:
        info.append("Domain age could not be determined")
    else:
        info.append(f"Domain age: {age_days} days (established)")

    # URL Shortener Check
    if check_url_shortener(url):
        score += 1
        warnings.append("Uses URL shortening service")
        reasons.append("Shortened URLs hide the real destination")

    # Typosquatting Check
    typos = check_domain_typosquatting(url)
    if typos:
        score += 3
        for typo in typos:
            warnings.append(typo)
        reasons.append("Domain name resembles well-known brand")

    # VirusTotal Check
    vt_malicious, vt_msg, vt_count = check_with_virustotal(url)
    if vt_malicious:
        score += 5
        warnings.append(f"⚠️ VIRUSTOTAL ALERT: {vt_msg}")
        reasons.append("URL flagged by security vendors")
    else:
        info.append(vt_msg)

    # Determine risk level
    if score >= 10:
        risk_level = "CRITICAL"
        risk_color = "red"
        recommendation = "DO NOT VISIT THIS LINK! High probability of phishing attack."
    elif score >= 7:
        risk_level = "HIGH"
        risk_color = "orange"
        recommendation = "This link is likely malicious. Avoid clicking."
    elif score >= 4:
        risk_level = "MEDIUM"
        risk_color = "yellow"
        recommendation = "Exercise caution. Verify the source before clicking."
    elif score >= 2:
        risk_level = "LOW"
        risk_color = "blue"
        recommendation = "Some suspicious indicators detected. Proceed with caution."
    else:
        risk_level = "SAFE"
        risk_color = "green"
        recommendation = "No major threats detected, but always verify sources."

    # Build result
    result = {
        'url': url,
        'risk_score': score,
        'risk_level': risk_level,
        'risk_color': risk_color,
        'recommendation': recommendation,
        'warnings': warnings,
        'reasons': reasons,
        'info': info,
        'details': {
            'url_length': url_length,
            'uses_https': is_https(url),
            'has_ip': has_ip_address(url),
            'subdomain_count': subdomain_count,
            'domain_age_days': age_days if age_days >= 0 else None,
            'uses_shortener': check_url_shortener(url),
            'suspicious_keywords': keywords,
            'virustotal_detections': vt_count
        },
        'educational_tips': [
            "Always verify the sender before clicking links",
            "Hover over links to preview the destination",
            "Check for HTTPS and padlock icon",
            "Be suspicious of urgency or threats",
            "When in doubt, go directly to the website"
        ]
    }

    return result


# ==============================
# Command Line Interface
# ==============================

def analyze_url_cli(url: str):
    """Command line interface for URL analysis"""
    print("\n" + "=" * 70)
    print("URL ANALYSIS REPORT")
    print("=" * 70)

    result = analyze_url_api(url)

    print(f"\n🔗 URL: {result['url']}")
    print(f"📊 Risk Score: {result['risk_score']}/15")
    print(f"⚠️  Risk Level: {result['risk_level']}")
    print(f"\n💡 Recommendation: {result['recommendation']}")

    if result['warnings']:
        print(f"\n🚨 WARNINGS:")
        for warning in result['warnings']:
            print(f"   • {warning}")

    if result['reasons']:
        print(f"\n📋 Reasons:")
        for reason in result['reasons']:
            print(f"   • {reason}")

    if result['info']:
        print(f"\nℹ️  Additional Information:")
        for i in result['info']:
            print(f"   • {i}")

    print(f"\n📚 Security Tips:")
    for tip in result['educational_tips']:
        print(f"   • {tip}")

    print("\n" + "=" * 70)


if __name__ == "__main__":
    # Command line usage
    test_url = input("Enter a URL to analyze: ").strip()

    if test_url:
        analyze_url_cli(test_url)
    else:
        print("❌ No URL provided")