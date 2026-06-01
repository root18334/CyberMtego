"""
Content Analysis Module - Updated for Flask API Integration
Analyzes email/text content for phishing indicators using NLP
"""

import re
import nltk
from nltk.corpus import stopwords
from nltk.tokenize import word_tokenize, sent_tokenize
from typing import Dict, List
from collections import Counter

# Download required NLTK data
try:
    nltk.data.find('tokenizers/punkt')
except LookupError:
    nltk.download('punkt', quiet=True)

try:
    nltk.data.find('corpora/stopwords')
except LookupError:
    nltk.download('stopwords', quiet=True)

# ==============================
# Phishing Indicators Database
# ==============================

URGENCY_KEYWORDS = [
    'urgent', 'immediately', 'asap', 'right now', 'expire', 'expires',
    'limited time', 'act now', 'don\'t wait', 'hurry', 'quick', 'fast',
    'within 24 hours', 'today only', 'deadline', 'last chance'
]

THREAT_KEYWORDS = [
    'suspended', 'suspend', 'closed', 'close', 'locked', 'lock',
    'terminated', 'terminate', 'deactivate', 'deleted', 'delete',
    'revoked', 'revoke', 'blocked', 'block', 'frozen', 'freeze'
]

FINANCIAL_KEYWORDS = [
    'payment', 'refund', 'transaction', 'invoice', 'billing', 'charge',
    'credit card', 'bank account', 'verify payment', 'update payment',
    'wire transfer', 'bitcoin', 'cryptocurrency', 'tax refund'
]

CREDENTIAL_KEYWORDS = [
    'password', 'username', 'login', 'signin', 'sign in', 'log in',
    'verify account', 'confirm identity', 'authentication', 'credentials',
    'security question', 'pin', 'ssn', 'social security'
]

PRIZE_KEYWORDS = [
    'winner', 'won', 'prize', 'congratulations', 'lucky', 'selected',
    'reward', 'free', 'gift', 'claim', 'sweepstakes', 'lottery'
]

AUTHORITY_KEYWORDS = [
    'ceo', 'cfo', 'president', 'director', 'manager', 'executive',
    'irs', 'fbi', 'government', 'court', 'legal', 'attorney'
]

ACTION_PHRASES = [
    'click here', 'click below', 'click this link', 'verify now',
    'confirm now', 'update now', 'download attachment', 'open attachment',
    'reply with', 'call us', 'contact us immediately'
]


# ==============================
# Analysis Functions
# ==============================

def analyze_urgency(text: str) -> Dict:
    """Detect urgency and time-pressure tactics"""
    text_lower = text.lower()
    found_urgency = [kw for kw in URGENCY_KEYWORDS if kw in text_lower]

    score = len(found_urgency)

    return {
        'found': found_urgency,
        'count': score,
        'severity': 'high' if score >= 3 else 'medium' if score >= 1 else 'low'
    }


def analyze_threats(text: str) -> Dict:
    """Detect threatening language"""
    text_lower = text.lower()
    found_threats = [kw for kw in THREAT_KEYWORDS if kw in text_lower]

    score = len(found_threats)

    return {
        'found': found_threats,
        'count': score,
        'severity': 'high' if score >= 3 else 'medium' if score >= 1 else 'low'
    }


def analyze_financial_requests(text: str) -> Dict:
    """Detect financial/payment requests"""
    text_lower = text.lower()
    found_financial = [kw for kw in FINANCIAL_KEYWORDS if kw in text_lower]

    score = len(found_financial)

    return {
        'found': found_financial,
        'count': score,
        'severity': 'high' if score >= 2 else 'medium' if score >= 1 else 'low'
    }


def analyze_credential_requests(text: str) -> Dict:
    """Detect requests for credentials"""
    text_lower = text.lower()
    found_credentials = [kw for kw in CREDENTIAL_KEYWORDS if kw in text_lower]

    score = len(found_credentials)

    return {
        'found': found_credentials,
        'count': score,
        'severity': 'critical' if score >= 2 else 'high' if score >= 1 else 'low'
    }


def analyze_prize_claims(text: str) -> Dict:
    """Detect too-good-to-be-true offers"""
    text_lower = text.lower()
    found_prizes = [kw for kw in PRIZE_KEYWORDS if kw in text_lower]

    score = len(found_prizes)

    return {
        'found': found_prizes,
        'count': score,
        'severity': 'high' if score >= 3 else 'medium' if score >= 1 else 'low'
    }


def analyze_authority_impersonation(text: str) -> Dict:
    """Detect authority impersonation"""
    text_lower = text.lower()
    found_authority = [kw for kw in AUTHORITY_KEYWORDS if kw in text_lower]

    score = len(found_authority)

    return {
        'found': found_authority,
        'count': score,
        'severity': 'high' if score >= 2 else 'medium' if score >= 1 else 'low'
    }


def analyze_action_requests(text: str) -> Dict:
    """Detect calls to action"""
    text_lower = text.lower()
    found_actions = [phrase for phrase in ACTION_PHRASES if phrase in text_lower]

    score = len(found_actions)

    return {
        'found': found_actions,
        'count': score,
        'severity': 'high' if score >= 2 else 'medium' if score >= 1 else 'low'
    }


def check_grammar_quality(text: str) -> Dict:
    """Basic grammar and spelling check"""
    issues = []

    # Check for multiple exclamation marks
    if re.search(r'!{2,}', text):
        issues.append("Multiple exclamation marks (!!)")

    # Check for all caps sentences
    sentences = sent_tokenize(text)
    caps_sentences = [s for s in sentences if s.isupper() and len(s) > 10]
    if caps_sentences:
        issues.append(f"All-caps sentences detected ({len(caps_sentences)})")

    # Check for common typos/substitutions
    typo_patterns = [
        (r'micros0ft', 'Microsoft with zero'),
        (r'paypa1', 'PayPal with number 1'),
        (r'g00gle', 'Google with zeros'),
    ]

    text_lower = text.lower()
    for pattern, description in typo_patterns:
        if re.search(pattern, text_lower):
            issues.append(f"Suspicious typo: {description}")

    return {
        'issues': issues,
        'count': len(issues),
        'severity': 'medium' if len(issues) >= 2 else 'low'
    }


def analyze_links(text: str) -> Dict:
    """Analyze links in content"""
    # Find URLs
    url_pattern = r'http[s]?://(?:[a-zA-Z]|[0-9]|[$-_@.&+]|[!*\\(\\),]|(?:%[0-9a-fA-F][0-9a-fA-F]))+'
    urls = re.findall(url_pattern, text)

    # Check for mismatched display text
    link_text_pattern = r'\[(.*?)\]\((http[s]?://[^\)]+)\)'
    mismatches = []

    for match in re.finditer(link_text_pattern, text):
        display_text = match.group(1)
        actual_url = match.group(2)

        # Check if display text suggests different URL
        if 'http' in display_text and display_text not in actual_url:
            mismatches.append(f"Display text '{display_text}' doesn't match actual URL")

    return {
        'url_count': len(urls),
        'urls': urls[:5],  # Return max 5 URLs
        'mismatches': mismatches,
        'severity': 'high' if mismatches else 'medium' if len(urls) > 3 else 'low'
    }


def analyze_sender_info(text: str) -> Dict:
    """Analyze sender-related information"""
    issues = []

    # Check for generic greetings
    generic_greetings = [
        'dear customer', 'dear user', 'dear member', 'dear client',
        'valued customer', 'dear sir/madam', 'hello user'
    ]

    text_lower = text.lower()
    for greeting in generic_greetings:
        if greeting in text_lower:
            issues.append(f"Generic greeting: '{greeting}'")
            break

    # Check for suspicious sender claims
    suspicious_senders = [
        'security team', 'support team', 'account team', 'verification team',
        'customer service', 'technical support'
    ]

    for sender in suspicious_senders:
        if sender in text_lower:
            issues.append(f"Vague sender: '{sender}' without company name")

    return {
        'issues': issues,
        'count': len(issues),
        'severity': 'medium' if len(issues) >= 1 else 'low'
    }


def calculate_content_complexity(text: str) -> Dict:
    """Analyze text complexity and readability"""
    words = word_tokenize(text)
    sentences = sent_tokenize(text)

    avg_word_length = sum(len(word) for word in words) / len(words) if words else 0
    avg_sentence_length = len(words) / len(sentences) if sentences else 0

    # Simple readability assessment
    complexity = 'low'
    if avg_word_length > 6 and avg_sentence_length > 20:
        complexity = 'high'
    elif avg_word_length > 5 or avg_sentence_length > 15:
        complexity = 'medium'

    return {
        'word_count': len(words),
        'sentence_count': len(sentences),
        'avg_word_length': round(avg_word_length, 2),
        'avg_sentence_length': round(avg_sentence_length, 2),
        'complexity': complexity
    }


# ==============================
# Main Analysis Function (API)
# ==============================

def analyze_content_api(content: str) -> Dict:
    """
    Comprehensive content analysis for API consumption
    Returns dictionary with analysis results
    """
    if not content or len(content.strip()) == 0:
        return {
            'error': 'No content provided',
            'risk_score': 0,
            'risk_level': 'UNKNOWN'
        }

    score = 0
    warnings = []
    red_flags = []
    info = []

    # Run all analysis functions
    urgency = analyze_urgency(content)
    threats = analyze_threats(content)
    financial = analyze_financial_requests(content)
    credentials = analyze_credential_requests(content)
    prizes = analyze_prize_claims(content)
    authority = analyze_authority_impersonation(content)
    actions = analyze_action_requests(content)
    grammar = check_grammar_quality(content)
    links = analyze_links(content)
    sender = analyze_sender_info(content)
    complexity = calculate_content_complexity(content)

    # Score urgency indicators
    if urgency['count'] > 0:
        score += urgency['count'] * 1
        warnings.append(f"Urgency tactics detected: {', '.join(urgency['found'][:3])}")
        red_flags.append("Creates artificial time pressure")

    # Score threats
    if threats['count'] > 0:
        score += threats['count'] * 2
        warnings.append(f"Threatening language: {', '.join(threats['found'][:3])}")
        red_flags.append("Uses fear tactics to manipulate action")

    # Score financial requests (high priority)
    if financial['count'] > 0:
        score += financial['count'] * 2
        warnings.append(f"Financial requests detected: {', '.join(financial['found'][:3])}")
        red_flags.append("Requests financial information or payment")

    # Score credential requests (critical)
    if credentials['count'] > 0:
        score += credentials['count'] * 3
        warnings.append(f"⚠️ CREDENTIAL REQUEST: {', '.join(credentials['found'][:3])}")
        red_flags.append("Asks for passwords or login information")

    # Score prize claims
    if prizes['count'] > 0:
        score += prizes['count'] * 1
        warnings.append(f"Too-good-to-be-true offers: {', '.join(prizes['found'][:3])}")
        red_flags.append("Offers unrealistic rewards or prizes")

    # Score authority impersonation
    if authority['count'] > 0:
        score += authority['count'] * 2
        warnings.append(f"Authority impersonation: {', '.join(authority['found'][:3])}")
        red_flags.append("Claims to be from authority figure or organization")

    # Score action requests
    if actions['count'] > 0:
        score += actions['count'] * 1
        warnings.append(f"Calls to action: {', '.join(actions['found'][:3])}")
        red_flags.append("Pressures immediate action")

    # Score grammar issues
    if grammar['count'] > 0:
        score += grammar['count']
        for issue in grammar['issues']:
            warnings.append(f"Grammar/spelling: {issue}")

    # Score link analysis
    if links['mismatches']:
        score += 3
        for mismatch in links['mismatches']:
            warnings.append(f"Link mismatch: {mismatch}")
        red_flags.append("Links don't match displayed text")
    elif links['url_count'] > 3:
        score += 1
        info.append(f"Multiple links detected ({links['url_count']})")

    # Score sender issues
    if sender['count'] > 0:
        score += sender['count']
        for issue in sender['issues']:
            warnings.append(f"Sender issue: {issue}")

    # Determine risk level
    if score >= 15:
        risk_level = "CRITICAL"
        risk_color = "red"
        recommendation = "⛔ DANGER: Multiple severe phishing indicators detected. Do not respond or click any links."
    elif score >= 10:
        risk_level = "HIGH"
        risk_color = "orange"
        recommendation = "⚠️ HIGH RISK: Strong indicators of phishing. Delete this message immediately."
    elif score >= 6:
        risk_level = "MEDIUM"
        risk_color = "yellow"
        recommendation = "⚠️ SUSPICIOUS: Several red flags detected. Verify through official channels before taking action."
    elif score >= 3:
        risk_level = "LOW"
        risk_color = "blue"
        recommendation = "ℹ️ CAUTION: Some suspicious elements present. Verify sender authenticity."
    else:
        risk_level = "SAFE"
        risk_color = "green"
        recommendation = "✅ Appears legitimate, but always verify unexpected communications."

    # Generate educational content
    educational_tips = []

    if urgency['count'] > 0 or threats['count'] > 0:
        educational_tips.append("Legitimate companies rarely create artificial urgency or threaten account closure")

    if credentials['count'] > 0:
        educational_tips.append("Never provide passwords or login credentials via email")

    if financial['count'] > 0:
        educational_tips.append("Verify financial requests through official company phone numbers or websites")

    if prizes['count'] > 0:
        educational_tips.append(
            "Be skeptical of unexpected prizes or offers - if it sounds too good to be true, it probably is")

    if sender['count'] > 0:
        educational_tips.append("Legitimate companies use your name, not generic greetings like 'Dear Customer'")

    if links['url_count'] > 0:
        educational_tips.append("Hover over links to preview destinations before clicking")

    # Build comprehensive result
    result = {
        'content_preview': content[:200] + '...' if len(content) > 200 else content,
        'risk_score': score,
        'max_score': 30,
        'risk_level': risk_level,
        'risk_color': risk_color,
        'recommendation': recommendation,
        'warnings': warnings,
        'red_flags': red_flags,
        'info': info,
        'analysis_details': {
            'urgency': {
                'detected': urgency['count'] > 0,
                'count': urgency['count'],
                'severity': urgency['severity'],
                'keywords': urgency['found'][:5]
            },
            'threats': {
                'detected': threats['count'] > 0,
                'count': threats['count'],
                'severity': threats['severity'],
                'keywords': threats['found'][:5]
            },
            'financial_requests': {
                'detected': financial['count'] > 0,
                'count': financial['count'],
                'severity': financial['severity'],
                'keywords': financial['found'][:5]
            },
            'credential_requests': {
                'detected': credentials['count'] > 0,
                'count': credentials['count'],
                'severity': credentials['severity'],
                'keywords': credentials['found'][:5]
            },
            'prize_claims': {
                'detected': prizes['count'] > 0,
                'count': prizes['count'],
                'severity': prizes['severity'],
                'keywords': prizes['found'][:5]
            },
            'authority_impersonation': {
                'detected': authority['count'] > 0,
                'count': authority['count'],
                'severity': authority['severity'],
                'keywords': authority['found'][:5]
            },
            'action_requests': {
                'detected': actions['count'] > 0,
                'count': actions['count'],
                'severity': actions['severity'],
                'phrases': actions['found'][:5]
            },
            'grammar_quality': {
                'issues_found': grammar['count'],
                'severity': grammar['severity'],
                'issues': grammar['issues']
            },
            'links': {
                'count': links['url_count'],
                'urls': links['urls'],
                'mismatches': links['mismatches'],
                'severity': links['severity']
            },
            'sender_analysis': {
                'issues_found': sender['count'],
                'severity': sender['severity'],
                'issues': sender['issues']
            },
            'content_stats': complexity
        },
        'educational_tips': educational_tips if educational_tips else [
            "Always verify unexpected communications",
            "Check sender email addresses carefully",
            "Be cautious of urgent requests",
            "Never share sensitive information via email",
            "When in doubt, contact the company directly using official contact info"
        ],
        'next_steps': [
            "Do not click any links in the message",
            "Do not reply or provide any information",
            "Report the message to your IT security team",
            "Delete the message after reporting",
            "If you clicked a link, change your passwords immediately"
        ] if risk_level in ['CRITICAL', 'HIGH'] else [
            "Verify the sender's email address",
            "Check for company branding and logos",
            "Contact the sender through official channels if unsure",
            "Look for grammatical errors or poor formatting",
            "Trust your instincts - report if something feels off"
        ]
    }

    return result


# ==============================
# Command Line Interface
# ==============================

def analyze_content_cli(content: str):
    """Command line interface for content analysis"""
    print("\n" + "=" * 70)
    print("CONTENT ANALYSIS REPORT")
    print("=" * 70)

    result = analyze_content_api(content)

    if 'error' in result:
        print(f"\n❌ Error: {result['error']}")
        return

    print(f"\n📊 Risk Score: {result['risk_score']}/{result['max_score']}")
    print(f"⚠️  Risk Level: {result['risk_level']}")
    print(f"\n💡 {result['recommendation']}")

    if result['warnings']:
        print(f"\n🚨 WARNINGS ({len(result['warnings'])}):")
        for warning in result['warnings']:
            print(f"   • {warning}")

    if result['red_flags']:
        print(f"\n🚩 RED FLAGS:")
        for flag in result['red_flags']:
            print(f"   • {flag}")

    if result['info']:
        print(f"\nℹ️  INFORMATION:")
        for i in result['info']:
            print(f"   • {i}")

    # Show detailed analysis
    details = result['analysis_details']
    print(f"\n📋 DETAILED ANALYSIS:")

    if details['urgency']['detected']:
        print(f"   • Urgency: {details['urgency']['count']} indicators ({details['urgency']['severity']})")

    if details['threats']['detected']:
        print(f"   • Threats: {details['threats']['count']} indicators ({details['threats']['severity']})")

    if details['financial_requests']['detected']:
        print(
            f"   • Financial: {details['financial_requests']['count']} requests ({details['financial_requests']['severity']})")

    if details['credential_requests']['detected']:
        print(
            f"   • Credentials: {details['credential_requests']['count']} requests ({details['credential_requests']['severity']})")

    if details['links']['count'] > 0:
        print(f"   • Links: {details['links']['count']} found")

    print(f"\n📚 SECURITY TIPS:")
    for tip in result['educational_tips']:
        print(f"   • {tip}")

    print(f"\n✅ NEXT STEPS:")
    for step in result['next_steps']:
        print(f"   {step}")

    print("\n" + "=" * 70)


# ==============================
# Web Scraping Function
# ==============================

def scrape_and_analyze_url(url: str) -> Dict:
    """Scrape content from URL and analyze it"""
    try:
        from bs4 import BeautifulSoup
        import requests

        response = requests.get(url, timeout=10)
        soup = BeautifulSoup(response.text, 'html.parser')

        # Extract visible text
        text = ' '.join([t.get_text() for t in soup.find_all(['p', 'span', 'div', 'h1', 'h2', 'h3'])])

        # Analyze the content
        result = analyze_content_api(text)
        result['source_url'] = url

        return result

    except Exception as e:
        return {
            'error': f"Failed to scrape URL: {str(e)}",
            'risk_score': 0,
            'risk_level': 'UNKNOWN'
        }


if __name__ == "__main__":
    # Command line usage
    print("Content Analysis Tool")
    print("=" * 70)
    print("Options:")
    print("1. Analyze text content")
    print("2. Scrape and analyze URL")

    choice = input("\nEnter choice (1 or 2): ").strip()

    if choice == '1':
        print("\nEnter or paste the content to analyze (press Enter twice to finish):")
        lines = []
        while True:
            line = input()
            if line:
                lines.append(line)
            else:
                break

        content = '\n'.join(lines)
        if content:
            analyze_content_cli(content)
        else:
            print("❌ No content provided")

    elif choice == '2':
        url = input("\nEnter URL to scrape and analyze: ").strip()
        if url:
            print("\n🔍 Scraping and analyzing...")
            result = scrape_and_analyze_url(url)

            if 'error' in result:
                print(f"❌ {result['error']}")
            else:
                analyze_content_cli(result['content_preview'])
        else:
            print("❌ No URL provided")

    else:
        print("❌ Invalid choice")