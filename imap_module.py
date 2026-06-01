"""
IMAP Email Protocol Module - Educational Tool
Demonstrates email authentication, header analysis, and security protocols
"""

import imaplib
import email
from email.header import decode_header
import re
from typing import Dict, List, Optional
from datetime import datetime


class EmailProtocolAnalyzer:
    """Analyzes email headers and authentication for educational purposes"""

    def __init__(self):
        self.connection = None

    def connect_imap(self, server: str, email_address: str, password: str, port: int = 993) -> bool:
        """
        Connect to IMAP server (for demonstration/training)
        NOTE: Use app-specific passwords for Gmail
        """
        try:
            self.connection = imaplib.IMAP4_SSL(server, port)
            self.connection.login(email_address, password)
            print(f"✅ Connected to {server}")
            return True
        except Exception as e:
            print(f"❌ Connection failed: {e}")
            return False

    def analyze_email_headers(self, raw_email: str) -> Dict:
        """
        Comprehensive email header analysis for phishing detection education
        """
        msg = email.message_from_string(raw_email)

        analysis = {
            'basic_info': {},
            'authentication': {},
            'routing': {},
            'security_flags': [],
            'red_flags': [],
            'educational_notes': []
        }

        # Basic Information
        analysis['basic_info'] = {
            'from': self._decode_header(msg.get('From', '')),
            'to': self._decode_header(msg.get('To', '')),
            'subject': self._decode_header(msg.get('Subject', '')),
            'date': msg.get('Date', 'Unknown'),
            'message_id': msg.get('Message-ID', 'None')
        }

        # Authentication Checks
        analysis['authentication'] = {
            'spf': self._check_spf(msg),
            'dkim': self._check_dkim(msg),
            'dmarc': self._check_dmarc(msg),
            'return_path': msg.get('Return-Path', 'Not present')
        }

        # Routing Information
        received_headers = msg.get_all('Received', [])
        analysis['routing'] = {
            'hop_count': len(received_headers),
            'received_headers': received_headers[:3],  # First 3 hops
            'originating_ip': self._extract_originating_ip(received_headers)
        }

        # Security Analysis
        from_address = analysis['basic_info']['from']
        return_path = analysis['authentication']['return_path']

        # Check for mismatched sender
        if return_path and return_path != 'Not present':
            return_domain = self._extract_domain(return_path)
            from_domain = self._extract_domain(from_address)

            if return_domain != from_domain:
                analysis['red_flags'].append(
                    f"🚩 MISMATCH: From domain ({from_domain}) doesn't match Return-Path ({return_domain})"
                )
                analysis['educational_notes'].append(
                    "Return-Path mismatch often indicates email spoofing"
                )

        # Check authentication failures
        if analysis['authentication']['spf'] == 'FAIL':
            analysis['red_flags'].append("🚩 SPF Check FAILED - Sender not authorized")
            analysis['educational_notes'].append(
                "SPF (Sender Policy Framework) failure means the sending server is not authorized"
            )

        if analysis['authentication']['dkim'] == 'FAIL':
            analysis['red_flags'].append("🚩 DKIM Signature INVALID - Email may be tampered")
            analysis['educational_notes'].append(
                "DKIM failure indicates the email may have been modified in transit"
            )

        if analysis['authentication']['dmarc'] == 'FAIL':
            analysis['red_flags'].append("🚩 DMARC Policy FAILED - High phishing risk")
            analysis['educational_notes'].append(
                "DMARC failure suggests the email failed domain authentication checks"
            )

        # Check for suspicious characteristics
        if len(received_headers) < 2:
            analysis['security_flags'].append(
                "⚠️ Unusually few email hops - may indicate direct sending"
            )

        if not msg.get('Message-ID'):
            analysis['red_flags'].append(
                "🚩 Missing Message-ID header - unusual for legitimate email"
            )

        # Calculate risk score
        risk_score = len(analysis['red_flags']) * 3 + len(analysis['security_flags']) * 1

        if risk_score >= 9:
            analysis['risk_assessment'] = {
                'level': 'CRITICAL',
                'score': risk_score,
                'recommendation': 'DO NOT TRUST - Multiple authentication failures detected'
            }
        elif risk_score >= 6:
            analysis['risk_assessment'] = {
                'level': 'HIGH',
                'score': risk_score,
                'recommendation': 'Likely phishing - Verify sender through official channels'
            }
        elif risk_score >= 3:
            analysis['risk_assessment'] = {
                'level': 'MEDIUM',
                'score': risk_score,
                'recommendation': 'Exercise caution - Some red flags present'
            }
        else:
            analysis['risk_assessment'] = {
                'level': 'LOW',
                'score': risk_score,
                'recommendation': 'Appears legitimate but always verify unexpected emails'
            }

        return analysis

    def _decode_header(self, header_value: str) -> str:
        """Decode email header that may be encoded"""
        if not header_value:
            return ""

        decoded_parts = decode_header(header_value)
        decoded_string = ""

        for part, encoding in decoded_parts:
            if isinstance(part, bytes):
                decoded_string += part.decode(encoding or 'utf-8', errors='ignore')
            else:
                decoded_string += part

        return decoded_string

    def _check_spf(self, msg) -> str:
        """Check SPF authentication result"""
        auth_results = msg.get('Authentication-Results', '')

        if 'spf=pass' in auth_results.lower():
            return 'PASS'
        elif 'spf=fail' in auth_results.lower():
            return 'FAIL'
        elif 'spf=softfail' in auth_results.lower():
            return 'SOFTFAIL'
        elif 'spf=neutral' in auth_results.lower():
            return 'NEUTRAL'
        else:
            return 'NOT CHECKED'

    def _check_dkim(self, msg) -> str:
        """Check DKIM signature"""
        auth_results = msg.get('Authentication-Results', '')
        dkim_signature = msg.get('DKIM-Signature', '')

        if 'dkim=pass' in auth_results.lower():
            return 'PASS'
        elif 'dkim=fail' in auth_results.lower():
            return 'FAIL'
        elif dkim_signature and 'dkim=' not in auth_results.lower():
            return 'PRESENT (not verified)'
        else:
            return 'NOT PRESENT'

    def _check_dmarc(self, msg) -> str:
        """Check DMARC policy compliance"""
        auth_results = msg.get('Authentication-Results', '')

        if 'dmarc=pass' in auth_results.lower():
            return 'PASS'
        elif 'dmarc=fail' in auth_results.lower():
            return 'FAIL'
        else:
            return 'NOT CHECKED'

    def _extract_domain(self, email_address: str) -> str:
        """Extract domain from email address"""
        match = re.search(r'@([\w\.-]+)', email_address)
        return match.group(1) if match else ''

    def _extract_originating_ip(self, received_headers: List[str]) -> Optional[str]:
        """Extract originating IP from Received headers"""
        if not received_headers:
            return None

        # Last Received header usually contains originating IP
        last_received = received_headers[-1]
        ip_match = re.search(r'\[?(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\]?', last_received)

        return ip_match.group(1) if ip_match else None

    def demonstrate_email_protocols(self) -> Dict:
        """
        Educational demonstration of email protocols
        Returns teaching material about SPF, DKIM, DMARC
        """
        return {
            'SPF': {
                'name': 'Sender Policy Framework',
                'purpose': 'Verifies that the sending mail server is authorized to send email for that domain',
                'how_it_works': 'Domain owner publishes a DNS TXT record listing authorized mail servers',
                'phishing_protection': 'Prevents spammers from forging the From address',
                'example': 'v=spf1 include:_spf.google.com ~all',
                'interpretation': {
                    'pass': 'Email sent from authorized server',
                    'fail': 'Email NOT from authorized server - likely spoofed',
                    'softfail': 'Possibly unauthorized - proceed with caution',
                    'neutral': 'No policy or inconclusive'
                }
            },
            'DKIM': {
                'name': 'DomainKeys Identified Mail',
                'purpose': 'Cryptographically signs email to prove it hasn\'t been tampered with',
                'how_it_works': 'Sending server adds digital signature; receiving server verifies using public key in DNS',
                'phishing_protection': 'Ensures email content hasn\'t been modified in transit',
                'signature_location': 'DKIM-Signature header',
                'interpretation': {
                    'pass': 'Email signature valid - content is authentic',
                    'fail': 'Signature invalid - email may be tampered or forged',
                    'not present': 'No signature - sender doesn\'t use DKIM'
                }
            },
            'DMARC': {
                'name': 'Domain-based Message Authentication, Reporting & Conformance',
                'purpose': 'Policy framework that uses SPF and DKIM to determine email authenticity',
                'how_it_works': 'Domain owner publishes policy; receiving server checks SPF/DKIM alignment',
                'phishing_protection': 'Strongest protection - combines SPF and DKIM with enforcement policy',
                'policies': {
                    'none': 'Monitor only - no action taken',
                    'quarantine': 'Deliver to spam/junk folder',
                    'reject': 'Reject the email completely'
                },
                'interpretation': {
                    'pass': 'Email passed SPF/DKIM alignment - highly trustworthy',
                    'fail': 'Failed alignment - likely phishing attempt'
                }
            },
            'best_practices': [
                'Always check Authentication-Results header',
                'Look for SPF=pass, DKIM=pass, DMARC=pass',
                'Verify Return-Path matches From domain',
                'Be suspicious if authentication headers are missing',
                'Cross-reference sender with known legitimate sources'
            ]
        }

    def generate_training_email_examples(self) -> Dict:
        """Generate example headers for training purposes"""
        return {
            'legitimate_email': '''From: security@example-bank.com
To: customer@gmail.com
Subject: Account Statement Available
Authentication-Results: mx.google.com;
       spf=pass smtp.mailfrom=example-bank.com;
       dkim=pass header.i=@example-bank.com;
       dmarc=pass
Return-Path: <security@example-bank.com>
Message-ID: <abc123@example-bank.com>''',

            'phishing_email': '''From: security@examp1e-bank.com
To: customer@gmail.com
Subject: URGENT: Verify Your Account Now
Authentication-Results: mx.google.com;
       spf=fail smtp.mailfrom=suspicious-server.ru;
       dkim=none;
       dmarc=fail
Return-Path: <noreply@suspicious-server.ru>
(Message-ID missing)''',

            'explanations': {
                'legitimate': [
                    '✅ SPF, DKIM, DMARC all PASS',
                    '✅ Return-Path matches From domain',
                    '✅ Message-ID present and matches domain',
                    '✅ Professional domain name'
                ],
                'phishing': [
                    '🚩 SPF FAIL - not sent from authorized server',
                    '🚩 DMARC FAIL - authentication failure',
                    '🚩 Return-Path from different domain (.ru)',
                    '🚩 Typosquatting: "examp1e" instead of "example"',
                    '🚩 Missing Message-ID',
                    '🚩 Urgent language in subject'
                ]
            }
        }

    def close(self):
        """Close IMAP connection"""
        if self.connection:
            try:
                self.connection.close()
                self.connection.logout()
                print("✅ IMAP connection closed")
            except:
                pass


# ==========================================
# DEMONSTRATION FUNCTION
# ==========================================

def demo_email_protocol_analyzer():
    """Demonstrate email protocol analysis capabilities"""
    print("=" * 70)
    print("EMAIL PROTOCOL ANALYZER - EDUCATIONAL DEMONSTRATION")
    print("=" * 70)

    analyzer = EmailProtocolAnalyzer()

    # 1. Demonstrate protocol explanations
    print("\n[1] Email Authentication Protocols Overview")
    print("-" * 70)

    protocols = analyzer.demonstrate_email_protocols()

    print("\n📧 SPF (Sender Policy Framework)")
    print(f"   Purpose: {protocols['SPF']['purpose']}")
    print(f"   Protection: {protocols['SPF']['phishing_protection']}")

    print("\n📧 DKIM (DomainKeys Identified Mail)")
    print(f"   Purpose: {protocols['DKIM']['purpose']}")
    print(f"   Protection: {protocols['DKIM']['phishing_protection']}")

    print("\n📧 DMARC (Domain-based Message Authentication)")
    print(f"   Purpose: {protocols['DMARC']['purpose']}")
    print(f"   Protection: {protocols['DMARC']['phishing_protection']}")

    # 2. Analyze example emails
    print("\n\n[2] Analyzing Example Emails")
    print("-" * 70)

    examples = analyzer.generate_training_email_examples()

    print("\n✅ LEGITIMATE EMAIL ANALYSIS:")
    print(examples['legitimate_email'])
    print("\nKey Indicators:")
    for indicator in examples['explanations']['legitimate']:
        print(f"   {indicator}")

    print("\n\n🚩 PHISHING EMAIL ANALYSIS:")
    print(examples['phishing_email'])
    print("\nRed Flags:")
    for flag in examples['explanations']['phishing']:
        print(f"   {flag}")

    # 3. Analyze a sample email header
    print("\n\n[3] Detailed Header Analysis")
    print("-" * 70)

    sample_email = """From: billing@paypa1-secure.com
To: victim@company.com
Subject: Action Required: Confirm Your Payment Information
Date: Mon, 20 Jan 2025 14:30:00 +0000
Authentication-Results: mail.company.com;
       spf=fail smtp.mailfrom=phishing-server.xyz;
       dkim=none;
       dmarc=fail
Return-Path: <bounce@phishing-server.xyz>
Received: from unknown [192.0.2.1] by mx.company.com

Your PayPal account has been limited. Click here to verify."""

    analysis = analyzer.analyze_email_headers(sample_email)

    print(f"\n📊 RISK ASSESSMENT: {analysis['risk_assessment']['level']}")
    print(f"   Risk Score: {analysis['risk_assessment']['score']}")
    print(f"   Recommendation: {analysis['risk_assessment']['recommendation']}")

    if analysis['red_flags']:
        print(f"\n🚩 RED FLAGS DETECTED ({len(analysis['red_flags'])}):")
        for flag in analysis['red_flags']:
            print(f"   {flag}")

    if analysis['educational_notes']:
        print(f"\n📚 EDUCATIONAL NOTES:")
        for note in analysis['educational_notes']:
            print(f"   • {note}")

    print(f"\n🔍 AUTHENTICATION DETAILS:")
    print(f"   SPF: {analysis['authentication']['spf']}")
    print(f"   DKIM: {analysis['authentication']['dkim']}")
    print(f"   DMARC: {analysis['authentication']['dmarc']}")

    print("\n" + "=" * 70)
    print("EDUCATIONAL DEMONSTRATION COMPLETED")
    print("=" * 70)
    print("\n💡 Key Takeaways:")
    print("   1. Always check email authentication headers")
    print("   2. SPF, DKIM, and DMARC should all PASS for legitimate emails")
    print("   3. Verify Return-Path matches the From domain")
    print("   4. Be suspicious of authentication failures")
    print("   5. Look for domain typosquatting (e.g., paypa1 vs paypal)")


if __name__ == "__main__":
    demo_email_protocol_analyzer()