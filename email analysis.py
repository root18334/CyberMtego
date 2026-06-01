#!/usr/bin/env python3
"""
phish_scanner.py

Defensive phishing scanner:
- Connects to IMAP
- Extracts URLs from messages
- Runs heuristic checks + optional VirusTotal lookup
- Produces console + JSON report

Usage:
    python phish_scanner.py

Edit CONFIG at the bottom with your IMAP credentials and options.
"""

import imaplib
import email
import re
import json
import time
import socket
import tldextract
import dns.resolver
import requests
from email.header import decode_header
from html import unescape
from urllib.parse import urlparse
from collections import defaultdict
import math
import sys

# ---------- Utilities ----------
URL_REGEX = re.compile(
    r'(?i)\b((?:https?://|www\.)[^\s"\'<>]+)', re.IGNORECASE
)

SUSPICIOUS_TLDS = {
    'zip','review','country','kim','top','work','men','website','stream','click','win',
    'gq','tk','ml'  # some very cheap tlds often abused
}

PHISH_KEYWORDS = [
    'verify', 'update', 'login', 'secure', 'bank', 'account', 'confirm', 'password',
    'urgent', 'immediately', 'suspended', 'limited', 'action required'
]

# ---------- Fetch emails via IMAP ----------
def fetch_messages_imap(host, username, password, mailbox='INBOX', limit=50, ssl=True):
    """Return list of (raw_message_bytes, uid) newest-first up to limit."""
    if ssl:
        M = imaplib.IMAP4_SSL(host)
    else:
        M = imaplib.IMAP4(host)
    M.login(username, password)
    M.select(mailbox)
    typ, data = M.search(None, 'ALL')
    if typ != 'OK':
        raise RuntimeError("IMAP search failed")
    ids = data[0].split()
    # take newest `limit`
    ids = ids[-limit:]
    messages = []
    for _id in reversed(ids):  # newest-first
        typ, msg_data = M.fetch(_id, '(RFC822)')
        if typ != 'OK':
            continue
        raw = msg_data[0][1]
        messages.append((raw, _id.decode()))
    M.logout()
    return messages

# ---------- Parse email ----------
def parse_email(raw_bytes):
    msg = email.message_from_bytes(raw_bytes)
    subject = _decode_header(msg.get('Subject', ''))
    from_ = _decode_header(msg.get('From', ''))
    date_ = msg.get('Date', '')
    body_texts = []
    for part in msg.walk():
        ctype = part.get_content_type()
        try:
            payload = part.get_payload(decode=True)
        except:
            payload = None
        if payload:
            try:
                text = payload.decode(part.get_content_charset() or 'utf-8', errors='replace')
            except:
                text = payload.decode('utf-8', errors='replace')
            if ctype == 'text/plain':
                body_texts.append(text)
            elif ctype == 'text/html':
                # strip tags simple way
                stripped = strip_tags(text)
                body_texts.append(stripped)
    body = "\n\n".join(body_texts) if body_texts else ""
    return {'subject': subject, 'from': from_, 'date': date_, 'body': body, 'raw': msg}

def _decode_header(value):
    if not value:
        return ''
    parts = decode_header(value)
    out = []
    for part, enc in parts:
        if isinstance(part, bytes):
            try:
                out.append(part.decode(enc or 'utf-8', errors='replace'))
            except:
                out.append(part.decode('utf-8', errors='replace'))
        else:
            out.append(part)
    return ''.join(out)

def strip_tags(html):
    # naive tag stripper; ok for extracting text for scanning
    text = re.sub(r'(?s)<script.*?>.*?</script>', '', html, flags=re.I)
    text = re.sub(r'(?s)<style.*?>.*?</style>', '', text, flags=re.I)
    text = re.sub(r'<[^>]+>', '', text)
    return unescape(text)

# ---------- Extract URLs ----------
def extract_urls(text):
    urls = set()
    # find http(s) and www patterns
    for m in URL_REGEX.finditer(text):
        url = m.group(1).rstrip('.,)"]')  # strip trailing punctuation
        if not url.lower().startswith('http'):
            url = 'http://' + url  # normalize www.foo -> http://www.foo
        urls.add(url)
    return list(urls)

# ---------- Heuristic URL checks ----------
def is_ip_hostname(netloc):
    # netloc may include port
    host = netloc.split(':')[0]
    return bool(re.match(r'^\d{1,3}(\.\d{1,3}){3}$', host))

def has_at_symbol(url):
    return '@' in url

def uses_punycode(hostname):
    return hostname.lower().startswith('xn--') or 'xn--' in hostname

def url_length_flags(url):
    l = len(url)
    return {
        'length': l,
        'long_url': l > 200,
        'very_long_url': l > 400
    }

def suspicious_tld(hostname):
    ext = tldextract.extract(hostname)
    return ext.suffix.lower() in SUSPICIOUS_TLDS

def query_string_length(url):
    p = urlparse(url)
    q = p.query or ''
    return len(q)

def path_entropy(url):
    # estimate entropy on path+query
    p = urlparse(url)
    sample = (p.path or '') + (p.query or '')
    if not sample:
        return 0.0
    freq = {}
    for ch in sample:
        freq[ch] = freq.get(ch, 0) + 1
    total = len(sample)
    ent = -sum((v/total) * math.log2(v/total) for v in freq.values())
    return ent

def contains_phish_keywords(url_or_text):
    lower = url_or_text.lower()
    found = [k for k in PHISH_KEYWORDS if k in lower]
    return found

def domain_resolution(domain):
    info = {'resolves': False, 'ips': [], 'mx': False}
    try:
        answers = dns.resolver.resolve(domain, 'A', lifetime=5)
        ips = [str(a) for a in answers]
        info['resolves'] = True
        info['ips'] = ips
    except Exception:
        pass
    try:
        mx = dns.resolver.resolve(domain, 'MX', lifetime=5)
        info['mx'] = len(list(mx)) > 0
    except Exception:
        info['mx'] = False
    return info

def heuristic_score_for_url(url):
    p = urlparse(url)
    host = p.hostname or ''
    netloc = p.netloc or ''
    reasons = []
    score = 0

    # IP address in hostname
    if is_ip_hostname(host):
        reasons.append('IP address used as hostname')
        score += 3

    # @ in URL
    if has_at_symbol(url):
        reasons.append('@ symbol in URL')
        score += 2

    # punycode
    if uses_punycode(host):
        reasons.append('punycode in hostname')
        score += 2

    # long URL
    length_info = url_length_flags(url)
    if length_info['long_url']:
        reasons.append('long URL (>200 chars)')
        score += 1
    if length_info['very_long_url']:
        reasons.append('very long URL (>400 chars)')
        score += 2

    # suspicious tld
    if suspicious_tld(host):
        reasons.append('suspicious/cheap TLD')
        score += 1

    # query string
    qlen = query_string_length(url)
    if qlen > 120:
        reasons.append('large querystring')
        score += 1

    # path entropy
    ent = path_entropy(url)
    if ent > 4.0:
        reasons.append('high path entropy (random-looking path)')
        score += 1

    # phish keywords
    kw = contains_phish_keywords(url)
    if kw:
        reasons.append('phishing keywords found: ' + ','.join(kw[:4]))
        score += min(3, len(kw))

    # domain resolution sanity check (fast)
    domain = host
    if domain:
        try:
            res = domain_resolution(domain)
            if not res['resolves']:
                reasons.append('domain does not resolve')
                score += 2
            elif not res['mx']:
                # domain resolves but no MX record (may be landing page)
                reasons.append('domain has no MX record')
                score += 0.5
        except Exception:
            # ignore DNS library errors
            pass

    return {'url': url, 'score': score, 'reasons': reasons, 'entropy': ent, 'query_len': qlen}

# ---------- VirusTotal optional ----------
def virustotal_lookup(url, api_key):
    """Return dict with 'malicious' bool and raw response if available.
    Note: This function uses the public vt API endpoints and may require changes
    based on VirusTotal API version. This is optional and requires an API key.
    """
    if not api_key:
        return None
    headers = {'x-apikey': api_key}
    # VT v3: submit URL for analysis or get url/report endpoint
    try:
        # first, /urls - submit URL, get id
        r = requests.post('https://www.virustotal.com/api/v3/urls',
                          data={'url': url}, headers=headers, timeout=10)
        if r.status_code not in (200, 201):
            return {'error': f'VT submit failed code {r.status_code}', 'raw': r.text}
        j = r.json()
        analysis_id = j.get('data', {}).get('id')
        if not analysis_id:
            return {'error': 'no analysis id', 'raw': j}
        # retrieve analysis
        time.sleep(1)  # small wait
        r2 = requests.get(f'https://www.virustotal.com/api/v3/analyses/{analysis_id}', headers=headers, timeout=10)
        if r2.status_code != 200:
            return {'error': f'VT analysis fetch {r2.status_code}', 'raw': r2.text}
        res = r2.json()
        # interpret — many ways to interpret; we look for positives
        stats = res.get('data', {}).get('attributes', {}).get('stats', {})
        malicious = stats.get('malicious', 0) + stats.get('suspicious', 0) > 0
        return {'malicious': malicious, 'stats': stats, 'raw': res}
    except Exception as e:
        return {'error': str(e)}

# ---------- Email-level scoring ----------
def score_email(parsed):
    """Score whole email: consider subject/body urgency words + URL flags"""
    score = 0
    reasons = []
    subj = parsed.get('subject', '')
    body = parsed.get('body', '')
    # urgency keywords in subject/body
    ufound = contains_phish_keywords(subj) + contains_phish_keywords(body)
    if ufound:
        reasons.append('urgency/credential keywords in subject/body')
        score += min(3, len(ufound))

    # extract urls
    urls = extract_urls(body + '\n' + subj)
    url_results = []
    for u in urls:
        r = heuristic_score_for_url(u)
        url_results.append(r)
        score += r['score']
    return {'email_score': score, 'reasons': reasons, 'urls': url_results, 'subject': subj, 'from': parsed.get('from'), 'date': parsed.get('date')}

# ---------- Main runner ----------
def scan_mailbox(config):
    host = config['imap_host']
    user = config['imap_user']
    pwd = config['imap_pass']
    limit = config.get('limit', 50)
    vt_key = config.get('virustotal_api_key')

    print(f"[+] Fetching up to {limit} messages from {host} as {user}")
    messages = fetch_messages_imap(host, user, pwd, limit=limit, ssl=config.get('imap_ssl', True))
    reports = []
    for raw, uid in messages:
        parsed = parse_email(raw)
        result = score_email(parsed)
        # optionally call VirusTotal for URLs that scored above threshold
        for uobj in result['urls']:
            if vt_key and uobj['score'] >= config.get('vt_threshold_score', 2):
                vt = virustotal_lookup(uobj['url'], vt_key)
                uobj['virustotal'] = vt
                # bump score if vt says malicious
                if vt and isinstance(vt, dict) and vt.get('malicious'):
                    uobj['score'] += 5
        # final flag
        flagged = result['email_score'] >= config.get('email_flag_score', 3) or any(u['score'] >= config.get('url_flag_score', 3) for u in result['urls'])
        result['flagged'] = flagged
        result['uid'] = uid
        reports.append(result)
    return reports

# ---------- Simple report pretty print ----------
def pretty_print_reports(reports, out_json=None):
    suspicious = [r for r in reports if r['flagged']]
    print(f"\nScanned {len(reports)} messages, {len(suspicious)} flagged as suspicious.")
    for r in suspicious:
        print("----")
        print(f"UID: {r.get('uid')}  From: {r.get('from')}\nSubject: {r.get('subject')}\nDate: {r.get('date')}")
        print(f"Email score: {r.get('email_score')}  Reasons: {', '.join(r.get('reasons') or [])}")
        for u in r['urls']:
            print(f"  URL: {u['url']}\n    score: {u['score']}  reasons: {u.get('reasons')}\n    entropy: {u.get('entropy'):.2f}  query_len: {u.get('query_len')}")
            if 'virustotal' in u:
                vt = u['virustotal']
                if isinstance(vt, dict) and vt.get('malicious'):
                    print("    VIRUSTOTAL: MALICIOUS")
                elif isinstance(vt, dict) and vt.get('error'):
                    print(f"    VIRUSTOTAL error: {vt.get('error')}")
        print("----")
    if out_json:
        with open(out_json, 'w', encoding='utf-8') as f:
            json.dump(reports, f, indent=2)
        print(f"JSON report written to {out_json}")

# ---------- Example config + run ----------
if __name__ == '__main__':
    # EDIT THESE before running
    CONFIG = {
        'imap_host': 'imap.gmail.com',
        'imap_user': 'example@gmail.com', # your email address
        'imap_pass': ' ', # get the 16 digit app password from your google account
        'imap_ssl': True,
        'mailbox': 'INBOX',
        'limit': 50,
        # scoring cutoffs
        'email_flag_score': 3,
        'url_flag_score': 3,
        # optional VirusTotal (set to None if not using)
        'virustotal_api_key': None,
        'vt_threshold_score': 3,
        'out_json': 'phish_report.json'
    }

    print("Phishing scanner (defensive). Make sure you have permission to scan this mailbox.\n")
    # Simple guard - avoid running with placeholder credentials
    if CONFIG['imap_host'].endswith('example.com') and CONFIG['imap_user'].endswith('example.com'):
        print("Edit CONFIG in the script with your IMAP server / user / password before running.")
        sys.exit(1)

    reports = scan_mailbox(CONFIG)
    pretty_print_reports(reports, out_json=CONFIG.get('out_json'))
