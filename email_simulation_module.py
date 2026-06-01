"""
Email Simulation Module - Phishing Email Generation and Tracking
Creates realistic phishing simulations with tracking capabilities
"""

import smtplib
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from datetime import datetime, timezone
import json
from typing import Dict, List, Optional
import random


class EmailSimulationModule:
    """Handles phishing email simulation creation and delivery"""

    def __init__(self, crypto_module, database_module, smtp_config=None):
        """
        Initialize email simulation module
        crypto_module: CryptoModule instance for token generation
        database_module: PhishingDatabase instance
        smtp_config: SMTP configuration dict (optional for testing)
        """
        self.crypto = crypto_module
        self.db = database_module
        self.smtp_config = smtp_config or {
            'server': 'smtp.gmail.com',
            'port': 587,
            'username': 'your-email@gmail.com',
            'password': 'your-app-password',
            'from_email': 'security-training@company.com',
            'from_name': 'Security Training Team'
        }

        self.base_url = 'http://localhost:5000'  # Change for production

    # ==========================================
    # SIMULATION TEMPLATES
    # ==========================================

    def get_template_variations(self) -> Dict:
        """Get various phishing email templates"""
        return {
            'urgent_verification': {
                'name': 'Urgent Account Verification',
                'difficulty': 'easy',
                'category': 'urgency',
                'subject': 'URGENT: Verify your account within 24 hours',
                'body_template': '''
Dear {user_name},

Your account has been flagged for suspicious activity. To prevent suspension, 
you must verify your identity within 24 hours.

Click here to verify: {tracking_link}

If you do not verify, your account will be permanently deactivated.

Best regards,
Security Team
                ''',
                'indicators': ['urgency', 'threatening_language', 'suspicious_link'],
                'learning_points': [
                    'Legitimate companies rarely threaten account closure via email',
                    'Always verify sender email address',
                    'Hover over links to see actual destination',
                    'Look for generic greetings instead of personalized ones'
                ]
            },

            'ceo_fraud': {
                'name': 'CEO Email Request',
                'difficulty': 'hard',
                'category': 'spear_phishing',
                'subject': 'Quick favor - need this done today',
                'body_template': '''
{user_name},

I'm in meetings all day but need you to handle something urgent.

Please process this payment: {tracking_link}

Don't call me, just get it done ASAP. I'll explain later.

Thanks,
{ceo_name}
CEO
                ''',
                'indicators': ['authority', 'urgency', 'unusual_request', 'bypassing_procedures'],
                'learning_points': [
                    'Verify unusual requests through official channels',
                    'Be suspicious of requests to bypass normal procedures',
                    'CEO impersonation is common in business email compromise',
                    'Always verify via phone or in-person for financial requests'
                ]
            },

            'prize_winner': {
                'name': 'Lottery Winner Notification',
                'difficulty': 'medium',
                'category': 'lottery_scam',
                'subject': 'Congratulations! You are a winner!',
                'body_template': '''
Dear Lucky Winner,

You have been selected as the winner of our ${amount} sweepstakes!

To claim your prize, click here: {tracking_link}

You must claim within 48 hours or the prize will be forfeited to another winner.

Congratulations again!
Prize Distribution Team
                ''',
                'indicators': ['too_good_to_be_true', 'urgency', 'unsolicited'],
                'learning_points': [
                    'You cannot win a contest you didn\'t enter',
                    'Legitimate prizes don\'t require immediate action',
                    'Be skeptical of unexpected windfall notifications',
                    'Real prize notifications come via official channels'
                ]
            },

            'password_reset': {
                'name': 'Password Reset Request',
                'difficulty': 'medium',
                'category': 'credential_theft',
                'subject': 'Password Reset Confirmation',
                'body_template': '''
Hello {user_name},

We received a request to reset your password. If this was you, 
please confirm by clicking below:

{tracking_link}

If you did not request this, please ignore this email.

Your password will remain unchanged unless you confirm.

Security Team
                ''',
                'indicators': ['looks_legitimate', 'urgency', 'social_engineering'],
                'learning_points': [
                    'Check sender email address carefully',
                    'Look for domain spoofing (e.g., micros0ft.com)',
                    'Don\'t click password reset links in emails',
                    'Go directly to the website if you need to reset'
                ]
            },

            'package_delivery': {
                'name': 'Package Delivery Notification',
                'difficulty': 'easy',
                'category': 'delivery_scam',
                'subject': 'Your package delivery failed - Action required',
                'body_template': '''
Dear Customer,

We attempted to deliver your package but were unsuccessful.

View delivery details: {tracking_link}

You must reschedule delivery within 3 business days or the 
package will be returned to sender.

Tracking #: {tracking_number}

Delivery Services
                ''',
                'indicators': ['urgency', 'unsolicited', 'suspicious_link'],
                'learning_points': [
                    'Verify you actually ordered something',
                    'Check tracking numbers on official carrier websites',
                    'Be wary of generic sender names',
                    'Look for poor grammar and formatting'
                ]
            },

            'it_support': {
                'name': 'IT Support Email',
                'difficulty': 'hard',
                'category': 'technical_support_scam',
                'subject': 'Action Required: Email Quota Exceeded',
                'body_template': '''
Dear {user_name},

Your email mailbox has exceeded its storage quota (98% full).

To prevent email delivery failures, please update your quota:
{tracking_link}

This must be completed by end of day.

IT Support Team
Support Ticket: #{ticket_number}
                ''',
                'indicators': ['technical_jargon', 'urgency', 'internal_impersonation'],
                'learning_points': [
                    'Verify IT requests through official support channels',
                    'Real IT never asks for passwords via email',
                    'Check email headers for spoofing',
                    'Contact IT directly if unsure about a request'
                ]
            }
        }

    # ==========================================
    # SIMULATION CREATION
    # ==========================================

    def create_simulation(self, user_id: int, template_name: str,
                          custom_params: Dict = None) -> Optional[int]:
        """
        Create a new phishing simulation
        Returns simulation ID
        """
        templates = self.get_template_variations()

        if template_name not in templates:
            print(f"❌ Template '{template_name}' not found")
            return None

        template = templates[template_name]

        # Get user info
        user = self.db.get_user(user_id)
        if not user:
            print(f"❌ User {user_id} not found")
            return None

        # Get or create email template in database
        db_template = self.db.get_email_templates()
        matching = [t for t in db_template if t['name'] == template['name']]

        if matching:
            template_id = matching[0]['template_id']
        else:
            template_id = self.db.create_email_template(
                name=template['name'],
                subject=template['subject'],
                body=template['body_template'],
                category=template['category'],
                difficulty=template['difficulty'],
                indicators=json.dumps(template['indicators'])
            )

        # Create simulation record
        sim_id = self.db.log_simulation(
            user_id=user_id,
            sim_type=template_name,
            template_id=template_id,
            difficulty=template['difficulty']
        )

        if not sim_id:
            return None

        # Generate tracking token
        tracking_token = self.crypto.generate_tracking_token(
            user_id=user_id,
            simulation_id=sim_id,
            expiry_hours=72  # 3 days to respond
        )

        # Build tracking link
        tracking_link = f"{self.base_url}/track/{tracking_token}"

        # Prepare email content with personalization
        params = custom_params or {}
        params.update({
            'user_name': user['name'],
            'tracking_link': tracking_link,
            'tracking_number': f"TRK{random.randint(100000, 999999)}",
            'ticket_number': f"{random.randint(10000, 99999)}",
            'amount': f"{random.choice([1000, 5000, 10000])}",
            'ceo_name': params.get('ceo_name', 'John Smith')
        })

        subject = template['subject']
        body = template['body_template'].format(**params)

        # Store simulation details
        self.db.log_audit(
            user_id=user_id,
            action='simulation_created',
            details=f"Template: {template_name}, Sim ID: {sim_id}"
        )

        return sim_id

    def send_simulation(self, user_id: int, template_name: str = None) -> Optional[int]:
        """
        Send phishing simulation email to user
        If no template specified, randomly selects one
        """
        if template_name is None:
            templates = list(self.get_template_variations().keys())
            template_name = random.choice(templates)

        sim_id = self.create_simulation(user_id, template_name)

        if sim_id:
            user = self.db.get_user(user_id)
            print(f"✅ Simulation {sim_id} created for {user['email']}")

            # In production, actually send email via SMTP
            # self._send_email(user['email'], subject, body)

            return sim_id

        return None

    def _send_email(self, to_email: str, subject: str, body: str) -> bool:
        """
        Actually send email via SMTP (use in production)
        """
        try:
            msg = MIMEMultipart('alternative')
            msg['Subject'] = subject
            msg['From'] = f"{self.smtp_config['from_name']} <{self.smtp_config['from_email']}>"
            msg['To'] = to_email

            # Create HTML version with styling
            html_body = f"""
            <html>
              <body style="font-family: Arial, sans-serif; line-height: 1.6;">
                {body.replace('\n', '<br>')}
              </body>
            </html>
            """

            part1 = MIMEText(body, 'plain')
            part2 = MIMEText(html_body, 'html')

            msg.attach(part1)
            msg.attach(part2)

            # Send email
            with smtplib.SMTP(self.smtp_config['server'], self.smtp_config['port']) as server:
                server.starttls()
                server.login(self.smtp_config['username'], self.smtp_config['password'])
                server.send_message(msg)

            print(f"✅ Email sent to {to_email}")
            return True

        except Exception as e:
            print(f"❌ Error sending email: {e}")
            return False

    # ==========================================
    # BATCH SIMULATIONS
    # ==========================================

    def send_batch_simulation(self, user_ids: List[int], template_name: str = None) -> Dict:
        """
        Send simulation to multiple users
        Returns summary of sent simulations
        """
        results = {
            'success': [],
            'failed': [],
            'total': len(user_ids)
        }

        for user_id in user_ids:
            sim_id = self.send_simulation(user_id, template_name)

            if sim_id:
                results['success'].append({'user_id': user_id, 'sim_id': sim_id})
            else:
                results['failed'].append(user_id)

        print(f"\n📊 Batch Simulation Results:")
        print(f"   ✅ Successful: {len(results['success'])}")
        print(f"   ❌ Failed: {len(results['failed'])}")

        return results

    def send_department_simulation(self, department: str, template_name: str = None) -> Dict:
        """Send simulation to entire department"""
        # Get all users in department
        users = self.db.execute_query(
            "SELECT user_id FROM users WHERE department = %s AND role = 'user'",
            (department,)
        )

        user_ids = [u['user_id'] for u in users]

        print(f"📧 Sending simulation to {department} department ({len(user_ids)} users)")

        return self.send_batch_simulation(user_ids, template_name)

    # ==========================================
    # LEARNING CONTENT
    # ==========================================

    def get_learning_points(self, sim_id: int) -> List[str]:
        """Get learning points for a specific simulation"""
        sim = self.db.get_simulation(sim_id)

        if not sim or not sim['simulation_type']:
            return []

        templates = self.get_template_variations()
        template = templates.get(sim['simulation_type'], {})

        return template.get('learning_points', [])

    def get_indicators_explanation(self, template_name: str) -> Dict:
        """Get detailed explanation of phishing indicators"""
        templates = self.get_template_variations()
        template = templates.get(template_name, {})

        indicator_explanations = {
            'urgency': 'Creates false time pressure to bypass rational thinking',
            'threatening_language': 'Uses fear to manipulate immediate action',
            'suspicious_link': 'Link destination doesn\'t match displayed text',
            'authority': 'Impersonates someone in position of power',
            'unusual_request': 'Asks for something outside normal procedures',
            'too_good_to_be_true': 'Offers unrealistic rewards or prizes',
            'poor_grammar': 'Contains spelling/grammar errors',
            'generic_greeting': 'Uses "Dear Customer" instead of your name',
            'unsolicited': 'You didn\'t initiate this communication',
            'bypassing_procedures': 'Asks you to skip normal processes',
            'technical_jargon': 'Uses technical terms to sound legitimate',
            'looks_legitimate': 'Appears professional but has subtle red flags',
            'social_engineering': 'Manipulates emotions and trust',
            'internal_impersonation': 'Pretends to be from your own organization'
        }

        indicators = template.get('indicators', [])

        return {
            indicator: indicator_explanations.get(indicator, 'Unknown indicator')
            for indicator in indicators
        }

    # ==========================================
    # TRAINING MODULES
    # ==========================================

    def get_training_modules(self) -> List[Dict]:
        """Get all available training modules"""
        return self.db.get_training_modules()

    def get_training_module(self, module_id: int) -> Optional[Dict]:
        """Get specific training module with content"""
        return self.db.get_training_module(module_id)

    def generate_personalized_training(self, user_id: int) -> List[Dict]:
        """
        Generate personalized training recommendations based on user performance
        """
        stats = self.db.get_user_stats(user_id)

        # Get user's simulation history
        simulations = self.db.get_user_simulations(user_id, limit=100)

        # Analyze weak points
        weak_categories = {}
        for sim in simulations:
            if sim['clicked_link']:
                category = sim['simulation_type']
                weak_categories[category] = weak_categories.get(category, 0) + 1

        # Recommend training based on weaknesses
        recommendations = []

        if stats['click_rate'] > 50:
            recommendations.append({
                'priority': 'HIGH',
                'module': 'Introduction to Phishing',
                'reason': 'High click rate indicates need for basic phishing awareness'
            })

        if weak_categories:
            top_weakness = max(weak_categories, key=weak_categories.get)
            recommendations.append({
                'priority': 'MEDIUM',
                'module': f'Advanced Training: {top_weakness}',
                'reason': f'Frequently falls for {top_weakness} simulations'
            })

        if stats['report_rate'] < 25:
            recommendations.append({
                'priority': 'MEDIUM',
                'module': 'Reporting Suspicious Emails',
                'reason': 'Low reporting rate - learn to identify and report threats'
            })

        return recommendations

    # ==========================================
    # CAMPAIGN MANAGEMENT
    # ==========================================

    def create_campaign(self, campaign_name: str, target_users: List[int],
                        schedule: Dict, templates: List[str]) -> Dict:
        """
        Create scheduled phishing campaign
        schedule: {'start_date': 'YYYY-MM-DD', 'frequency': 'weekly', 'duration_weeks': 4}
        """
        campaign = {
            'name': campaign_name,
            'target_users': target_users,
            'schedule': schedule,
            'templates': templates,
            'created_at': datetime.now(timezone.utc).isoformat(),
            'status': 'scheduled'
        }

        print(f"✅ Campaign '{campaign_name}' created")
        print(f"   Targets: {len(target_users)} users")
        print(f"   Templates: {len(templates)}")
        print(f"   Schedule: {schedule['frequency']} for {schedule['duration_weeks']} weeks")

        return campaign

    # ==========================================
    # STATISTICS AND REPORTING
    # ==========================================

    def get_simulation_stats(self, sim_id: int) -> Dict:
        """Get detailed statistics for a simulation"""
        sim = self.db.get_simulation(sim_id)

        if not sim:
            return {}

        responses = self.db.execute_query(
            "SELECT * FROM responses WHERE sim_id = %s ORDER BY action_time",
            (sim_id,)
        )

        return {
            'simulation_id': sim_id,
            'user_id': sim['user_id'],
            'type': sim['simulation_type'],
            'sent_at': sim['sent_at'],
            'opened': sim['opened'],
            'clicked': sim['clicked_link'],
            'reported': sim['reported'],
            'responses': responses,
            'total_responses': len(responses)
        }

    def get_template_effectiveness(self) -> List[Dict]:
        """Analyze effectiveness of different templates"""
        results = self.db.execute_query('''
                                        SELECT simulation_type,
                                               COUNT(*)                                                   as total_sent,
                                               SUM(CASE WHEN clicked_link = TRUE THEN 1 ELSE 0 END)       as click_count,
                                               SUM(CASE WHEN reported = TRUE THEN 1 ELSE 0 END)           as report_count,
                                               AVG(CASE WHEN clicked_link = TRUE THEN 1 ELSE 0 END) * 100 as click_rate,
                                               AVG(CASE WHEN reported = TRUE THEN 1 ELSE 0 END) * 100     as report_rate
                                        FROM simulations
                                        GROUP BY simulation_type
                                        ORDER BY click_rate DESC
                                        ''')

        return results


# ==========================================
# DEMONSTRATION
# ==========================================

def demo_email_simulation():
    """Demonstrate email simulation module"""
    print("=" * 70)
    print("EMAIL SIMULATION MODULE DEMONSTRATION")
    print("=" * 70)

    from crypto_module import CryptoModule
    from database_module import PhishingDatabase

    # Initialize modules
    crypto = CryptoModule()

    db_config = {
        'host': 'localhost',
        'port': 3306,
        'user': 'Phsh',
        'password': 'password',
        'database': 'phishing_training'
    }

    db = PhishingDatabase(db_config)
    email_sim = EmailSimulationModule(crypto, db)

    print("\n[1] Available Email Templates:")
    print("-" * 70)

    templates = email_sim.get_template_variations()
    for template_name, template_data in templates.items():
        print(f"\n📧 {template_data['name']}")
        print(f"   Difficulty: {template_data['difficulty']}")
        print(f"   Category: {template_data['category']}")
        print(f"   Indicators: {', '.join(template_data['indicators'])}")

    print("\n\n[2] Creating Sample Simulation:")
    print("-" * 70)

    # Get a test user
    users = db.execute_query("SELECT user_id, email, name FROM users WHERE role = 'user' LIMIT 1")

    if users:
        test_user = users[0]
        print(f"\nTarget User: {test_user['name']} ({test_user['email']})")

        # Create simulation
        sim_id = email_sim.create_simulation(
            user_id=test_user['user_id'],
            template_name='urgent_verification'
        )

        if sim_id:
            print(f"✅ Simulation created with ID: {sim_id}")

            # Get simulation stats
            stats = email_sim.get_simulation_stats(sim_id)
            print(f"\n📊 Simulation Details:")
            print(f"   Type: {stats['type']}")
            print(f"   Sent: {stats['sent_at']}")
            print(f"   Opened: {stats['opened']}")
            print(f"   Clicked: {stats['clicked']}")
            print(f"   Reported: {stats['reported']}")

            # Get learning points
            learning_points = email_sim.get_learning_points(sim_id)
            print(f"\n💡 Learning Points:")
            for i, point in enumerate(learning_points, 1):
                print(f"   {i}. {point}")

            # Get indicator explanations
            indicators = email_sim.get_indicators_explanation('urgent_verification')
            print(f"\n🚩 Red Flag Indicators:")
            for indicator, explanation in indicators.items():
                print(f"   • {indicator}: {explanation}")

    print("\n\n[3] Batch Simulation:")
    print("-" * 70)

    # Get multiple users
    all_users = db.execute_query("SELECT user_id FROM users WHERE role = 'user' LIMIT 3")
    user_ids = [u['user_id'] for u in all_users]

    if user_ids:
        results = email_sim.send_batch_simulation(user_ids, 'ceo_fraud')
        print(f"\n✅ Batch simulation completed")
        print(f"   Successful: {len(results['success'])}")
        print(f"   Failed: {len(results['failed'])}")

    print("\n\n[4] Personalized Training Recommendations:")
    print("-" * 70)

    if users:
        recommendations = email_sim.generate_personalized_training(test_user['user_id'])

        if recommendations:
            print(f"\n📚 Recommended Training for {test_user['name']}:")
            for rec in recommendations:
                print(f"\n   Priority: {rec['priority']}")
                print(f"   Module: {rec['module']}")
                print(f"   Reason: {rec['reason']}")
        else:
            print("\n✅ No additional training needed - good performance!")

    print("\n\n[5] Template Effectiveness Analysis:")
    print("-" * 70)

    effectiveness = email_sim.get_template_effectiveness()

    if effectiveness:
        print("\n📈 Template Performance:")
        for template in effectiveness:
            print(f"\n   Template: {template['simulation_type']}")
            print(f"   Total Sent: {template['total_sent']}")
            print(f"   Click Rate: {template['click_rate']:.2f}%")
            print(f"   Report Rate: {template['report_rate']:.2f}%")

    db.close()

    print("\n" + "=" * 70)
    print("EMAIL SIMULATION MODULE DEMO COMPLETED")
    print("=" * 70)


if __name__ == "__main__":
    demo_email_simulation()