"""
GRC Module - Governance, Risk & Compliance
Maps phishing simulation results to security frameworks (MITRE ATT&CK, NIST)
Provides risk scoring, compliance tracking, and actionable recommendations
"""

import json
from datetime import datetime, timezone
from typing import Dict, List
from enum import Enum


class RiskLevel(Enum):
    """Risk severity levels"""
    CRITICAL = 5
    HIGH = 4
    MEDIUM = 3
    LOW = 2
    MINIMAL = 1


class ComplianceFramework(Enum):
    """Supported compliance frameworks"""
    NIST_CSF = "NIST Cybersecurity Framework"
    ISO_27001 = "ISO/IEC 27001"
    MITRE_ATTACK = "MITRE ATT&CK"
    CIS_CONTROLS = "CIS Controls"
    GDPR = "GDPR"


class GRCModule:
    """Governance, Risk, and Compliance management for phishing simulations"""

    def __init__(self):
        self.mitre_mappings = self._load_mitre_mappings()
        self.nist_mappings = self._load_nist_mappings()
        self.cis_mappings = self._load_cis_mappings()

    # ==========================================
    # MITRE ATT&CK MAPPINGS
    # ==========================================

    def _load_mitre_mappings(self) -> Dict:
        """Load MITRE ATT&CK technique mappings for phishing"""
        return {
            'T1566.001': {
                'name': 'Phishing: Spearphishing Attachment',
                'tactic': 'Initial Access',
                'description': 'Adversaries send spearphishing emails with malicious attachments',
                'mitigation': 'User awareness training, email filtering, attachment scanning'
            },
            'T1566.002': {
                'name': 'Phishing: Spearphishing Link',
                'tactic': 'Initial Access',
                'description': 'Adversaries send spearphishing emails with malicious links',
                'mitigation': 'URL filtering, security awareness training, email authentication'
            },
            'T1566.003': {
                'name': 'Phishing: Spearphishing via Service',
                'tactic': 'Initial Access',
                'description': 'Adversaries use third-party services to send phishing messages',
                'mitigation': 'Monitor third-party services, security awareness training'
            },
            'T1589': {
                'name': 'Gather Victim Identity Information',
                'tactic': 'Reconnaissance',
                'description': 'Adversaries gather information about victim identities',
                'mitigation': 'Limit public exposure of organizational information'
            },
            'T1598': {
                'name': 'Phishing for Information',
                'tactic': 'Reconnaissance',
                'description': 'Adversaries send phishing messages to elicit sensitive information',
                'mitigation': 'Security awareness training, email authentication protocols'
            }
        }

    # ==========================================
    # NIST CSF MAPPINGS
    # ==========================================

    def _load_nist_mappings(self) -> Dict:
        """Load NIST Cybersecurity Framework mappings"""
        return {
            'PR.AT-1': {
                'function': 'Protect',
                'category': 'Awareness and Training',
                'subcategory': 'All users are informed and trained',
                'description': 'Users receive phishing awareness training',
                'implementation': 'Regular phishing simulations and training programs'
            },
            'PR.AT-2': {
                'function': 'Protect',
                'category': 'Awareness and Training',
                'subcategory': 'Privileged users understand roles and responsibilities',
                'description': 'Privileged users receive targeted training',
                'implementation': 'Specialized training for admins and executives'
            },
            'DE.CM-1': {
                'function': 'Detect',
                'category': 'Security Continuous Monitoring',
                'subcategory': 'Network monitored to detect potential cybersecurity events',
                'description': 'Monitor for phishing attempts and suspicious emails',
                'implementation': 'Email gateway monitoring, link tracking'
            },
            'RS.CO-2': {
                'function': 'Respond',
                'category': 'Communications',
                'subcategory': 'Incidents are reported consistent with established criteria',
                'description': 'Users report suspected phishing attempts',
                'implementation': 'Phishing reporting button, incident reporting process'
            },
            'ID.RA-1': {
                'function': 'Identify',
                'category': 'Risk Assessment',
                'subcategory': 'Asset vulnerabilities are identified and documented',
                'description': 'Identify users vulnerable to phishing attacks',
                'implementation': 'Track simulation results, identify high-risk users'
            }
        }

    # ==========================================
    # CIS CONTROLS MAPPINGS
    # ==========================================

    def _load_cis_mappings(self) -> Dict:
        """Load CIS Controls mappings"""
        return {
            'CIS-14.1': {
                'control': 'Security Awareness and Skills Training',
                'subcontrol': 'Establish and Maintain a Security Awareness Program',
                'description': 'Establish and maintain security awareness training',
                'implementation': 'Phishing simulation campaigns'
            },
            'CIS-14.2': {
                'control': 'Security Awareness and Skills Training',
                'subcontrol': 'Train Workforce on Secure Authentication',
                'description': 'Train users on secure authentication practices',
                'implementation': 'Include credential phishing scenarios'
            },
            'CIS-14.6': {
                'control': 'Security Awareness and Skills Training',
                'subcontrol': 'Train on Recognizing and Reporting Security Incidents',
                'description': 'Train users to recognize and report phishing',
                'implementation': 'Phishing reporting mechanisms and feedback'
            }
        }

    # ==========================================
    # RISK SCORING ENGINE
    # ==========================================

    def calculate_user_risk_score(self, user_stats: Dict) -> Dict:
        """
        Calculate risk score for individual user based on simulation performance
        Returns risk level and detailed breakdown
        """
        total_simulations = user_stats.get('total_simulations', 0)
        clicked_count = user_stats.get('clicked_count', 0)
        reported_count = user_stats.get('reported_count', 0)

        if total_simulations == 0:
            return {
                'risk_score': 0,
                'risk_level': RiskLevel.MINIMAL,
                'message': 'No simulation data available'
            }

        # Calculate metrics
        click_rate = (clicked_count / total_simulations) * 100
        report_rate = (reported_count / total_simulations) * 100

        # Risk scoring algorithm
        risk_score = 0

        # High click rate increases risk
        if click_rate >= 75:
            risk_score += 40
        elif click_rate >= 50:
            risk_score += 30
        elif click_rate >= 25:
            risk_score += 20
        else:
            risk_score += 10

        # Low report rate increases risk
        if report_rate < 10:
            risk_score += 30
        elif report_rate < 25:
            risk_score += 20
        elif report_rate < 50:
            risk_score += 10
        else:
            risk_score += 0

        # Recent activity (if available)
        recent_clicks = user_stats.get('recent_clicks', 0)
        if recent_clicks > 2:
            risk_score += 20
        elif recent_clicks > 0:
            risk_score += 10

        # Determine risk level
        if risk_score >= 80:
            risk_level = RiskLevel.CRITICAL
        elif risk_score >= 60:
            risk_level = RiskLevel.HIGH
        elif risk_score >= 40:
            risk_level = RiskLevel.MEDIUM
        elif risk_score >= 20:
            risk_level = RiskLevel.LOW
        else:
            risk_level = RiskLevel.MINIMAL

        return {
            'risk_score': risk_score,
            'risk_level': risk_level,
            'click_rate': round(click_rate, 2),
            'report_rate': round(report_rate, 2),
            'recommendations': self._generate_user_recommendations(risk_level, click_rate, report_rate)
        }

    def calculate_organizational_risk(self, all_user_stats: List[Dict]) -> Dict:
        """Calculate overall organizational phishing risk"""
        if not all_user_stats:
            return {'risk_level': RiskLevel.MINIMAL, 'message': 'No data available'}

        total_users = len(all_user_stats)
        high_risk_users = 0
        total_click_rate = 0
        total_report_rate = 0

        for user in all_user_stats:
            user_risk = self.calculate_user_risk_score(user)

            if user_risk['risk_level'] in [RiskLevel.CRITICAL, RiskLevel.HIGH]:
                high_risk_users += 1

            total_click_rate += user_risk.get('click_rate', 0)
            total_report_rate += user_risk.get('report_rate', 0)

        avg_click_rate = total_click_rate / total_users
        avg_report_rate = total_report_rate / total_users
        high_risk_percentage = (high_risk_users / total_users) * 100

        # Organizational risk level
        if high_risk_percentage >= 50 or avg_click_rate >= 60:
            org_risk_level = RiskLevel.CRITICAL
        elif high_risk_percentage >= 30 or avg_click_rate >= 40:
            org_risk_level = RiskLevel.HIGH
        elif high_risk_percentage >= 15 or avg_click_rate >= 25:
            org_risk_level = RiskLevel.MEDIUM
        elif high_risk_percentage >= 5:
            org_risk_level = RiskLevel.LOW
        else:
            org_risk_level = RiskLevel.MINIMAL

        return {
            'organizational_risk_level': org_risk_level,
            'total_users': total_users,
            'high_risk_users': high_risk_users,
            'high_risk_percentage': round(high_risk_percentage, 2),
            'avg_click_rate': round(avg_click_rate, 2),
            'avg_report_rate': round(avg_report_rate, 2),
            'recommendations': self._generate_org_recommendations(org_risk_level, avg_click_rate, avg_report_rate)
        }

    # ==========================================
    # RECOMMENDATIONS ENGINE
    # ==========================================

    def _generate_user_recommendations(self, risk_level: RiskLevel, click_rate: float, report_rate: float) -> List[str]:
        """Generate personalized recommendations for users"""
        recommendations = []

        if risk_level in [RiskLevel.CRITICAL, RiskLevel.HIGH]:
            recommendations.append("🎯 PRIORITY: Schedule mandatory one-on-one security training")
            recommendations.append("📧 Enroll in advanced phishing recognition course")

        if click_rate > 50:
            recommendations.append("⚠️ Review safe link clicking practices")
            recommendations.append("🔍 Always verify sender email addresses before clicking links")
            recommendations.append("💡 Hover over links to preview URLs before clicking")

        if report_rate < 25:
            recommendations.append("📢 Learn how to report suspicious emails")
            recommendations.append("🚨 Practice using the phishing report button")

        if risk_level == RiskLevel.MINIMAL:
            recommendations.append("✅ Excellent work! Continue current practices")
            recommendations.append("🌟 Consider becoming a security champion in your team")

        return recommendations

    def _generate_org_recommendations(self, risk_level: RiskLevel, avg_click_rate: float, avg_report_rate: float) -> \
    List[str]:
        """Generate organizational-level recommendations"""
        recommendations = []

        if risk_level in [RiskLevel.CRITICAL, RiskLevel.HIGH]:
            recommendations.append("🚨 URGENT: Implement immediate organization-wide security awareness campaign")
            recommendations.append("📊 Increase frequency of phishing simulations")
            recommendations.append("🛡️ Deploy additional email security controls (DMARC, DKIM, SPF)")

        if avg_click_rate > 40:
            recommendations.append("📧 Review and strengthen email filtering policies")
            recommendations.append("🎓 Mandate quarterly phishing awareness training for all staff")
            recommendations.append("🔗 Implement URL rewriting/sandboxing for external links")

        if avg_report_rate < 30:
            recommendations.append("📢 Promote phishing reporting mechanisms more visibly")
            recommendations.append("🏆 Implement rewards program for reporting phishing attempts")
            recommendations.append("💬 Create easy-to-use reporting channels (button, email alias)")

        recommendations.append("📋 Review and update incident response procedures")
        recommendations.append("🔐 Consider implementing multi-factor authentication (MFA) organization-wide")

        return recommendations

    # ==========================================
    # COMPLIANCE REPORTING
    # ==========================================

    def generate_compliance_report(self, framework: ComplianceFramework, simulation_data: Dict) -> Dict:
        """Generate compliance report for specific framework"""
        report = {
            'framework': framework.value,
            'generated_at': datetime.now(timezone.utc).isoformat(),
            'controls_addressed': [],
            'compliance_score': 0,
            'gaps': []
        }

        if framework == ComplianceFramework.NIST_CSF:
            report['controls_addressed'] = self._map_to_nist(simulation_data)
        elif framework == ComplianceFramework.MITRE_ATTACK:
            report['controls_addressed'] = self._map_to_mitre(simulation_data)
        elif framework == ComplianceFramework.CIS_CONTROLS:
            report['controls_addressed'] = self._map_to_cis(simulation_data)

        # Calculate compliance score
        total_controls = len(report['controls_addressed'])
        implemented_controls = sum(1 for c in report['controls_addressed'] if c.get('status') == 'Implemented')

        if total_controls > 0:
            report['compliance_score'] = round((implemented_controls / total_controls) * 100, 2)

        return report

    def _map_to_nist(self, simulation_data: Dict) -> List[Dict]:
        """Map simulation results to NIST CSF controls"""
        controls = []

        for control_id, control_info in self.nist_mappings.items():
            status = 'Implemented' if simulation_data.get('simulations_run', 0) > 0 else 'Not Implemented'

            controls.append({
                'control_id': control_id,
                'name': control_info['subcategory'],
                'function': control_info['function'],
                'status': status,
                'implementation': control_info['implementation']
            })

        return controls

    def _map_to_mitre(self, simulation_data: Dict) -> List[Dict]:
        """Map simulation results to MITRE ATT&CK techniques"""
        techniques = []

        for tech_id, tech_info in self.mitre_mappings.items():
            coverage = 'Covered' if simulation_data.get('simulations_run', 0) > 0 else 'Not Covered'

            techniques.append({
                'technique_id': tech_id,
                'name': tech_info['name'],
                'tactic': tech_info['tactic'],
                'coverage': coverage,
                'mitigation': tech_info['mitigation']
            })

        return techniques

    def _map_to_cis(self, simulation_data: Dict) -> List[Dict]:
        """Map simulation results to CIS Controls"""
        controls = []

        for control_id, control_info in self.cis_mappings.items():
            status = 'Implemented' if simulation_data.get('simulations_run', 0) > 0 else 'Not Implemented'

            controls.append({
                'control_id': control_id,
                'control': control_info['control'],
                'subcontrol': control_info['subcontrol'],
                'status': status,
                'implementation': control_info['implementation']
            })

        return controls

    # ==========================================
    # EXECUTIVE SUMMARY
    # ==========================================

    def generate_executive_summary(self, org_risk: Dict, total_simulations: int) -> str:
        """Generate executive-level summary of phishing program"""
        risk_level = org_risk['organizational_risk_level']

        summary = f"""
╔══════════════════════════════════════════════════════════════╗
║          PHISHING SIMULATION - EXECUTIVE SUMMARY             ║
╚══════════════════════════════════════════════════════════════╝

📊 ORGANIZATIONAL RISK LEVEL: {risk_level.name}
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

📈 KEY METRICS:
  • Total Users Assessed: {org_risk['total_users']}
  • High-Risk Users: {org_risk['high_risk_users']} ({org_risk['high_risk_percentage']}%)
  • Average Click Rate: {org_risk['avg_click_rate']}%
  • Average Report Rate: {org_risk['avg_report_rate']}%
  • Total Simulations Run: {total_simulations}

🎯 TOP RECOMMENDATIONS:
"""
        for i, rec in enumerate(org_risk['recommendations'][:5], 1):
            summary += f"  {i}. {rec}\n"

        summary += f"""
📋 COMPLIANCE STATUS:
  • NIST CSF: Awareness & Training controls addressed
  • MITRE ATT&CK: T1566.* techniques covered
  • CIS Control 14: Security Awareness Training implemented

🔍 RISK ASSESSMENT:
"""
        if risk_level == RiskLevel.CRITICAL:
            summary += "  ⚠️  CRITICAL: Immediate action required to address vulnerabilities\n"
        elif risk_level == RiskLevel.HIGH:
            summary += "  🔴 HIGH: Significant phishing susceptibility detected\n"
        elif risk_level == RiskLevel.MEDIUM:
            summary += "  🟡 MEDIUM: Moderate risk - continued training recommended\n"
        else:
            summary += "  🟢 LOW: Good security posture - maintain current practices\n"

        summary += "\n" + "═" * 63 + "\n"

        return summary


# ==========================================
# DEMONSTRATION
# ==========================================

def demo_grc_module():
    """Demonstrate GRC module capabilities"""
    print("=" * 70)
    print("GRC MODULE - GOVERNANCE, RISK & COMPLIANCE DEMONSTRATION")
    print("=" * 70)

    grc = GRCModule()

    # Sample user data
    user1_stats = {
        'total_simulations': 10,
        'clicked_count': 7,
        'reported_count': 1,
        'recent_clicks': 3
    }

    user2_stats = {
        'total_simulations': 10,
        'clicked_count': 2,
        'reported_count': 6,
        'recent_clicks': 0
    }

    print("\n[1] USER RISK ASSESSMENT")
    print("-" * 70)

    # High-risk user
    print("\n👤 User 1 (High Risk):")
    risk1 = grc.calculate_user_risk_score(user1_stats)
    print(f"   Risk Score: {risk1['risk_score']}/100")
    print(f"   Risk Level: {risk1['risk_level'].name}")
    print(f"   Click Rate: {risk1['click_rate']}%")
    print(f"   Report Rate: {risk1['report_rate']}%")
    print("\n   Recommendations:")
    for rec in risk1['recommendations']:
        print(f"   • {rec}")

    # Low-risk user
    print("\n👤 User 2 (Low Risk):")
    risk2 = grc.calculate_user_risk_score(user2_stats)
    print(f"   Risk Score: {risk2['risk_score']}/100")
    print(f"   Risk Level: {risk2['risk_level'].name}")
    print(f"   Click Rate: {risk2['click_rate']}%")
    print(f"   Report Rate: {risk2['report_rate']}%")

    print("\n[2] ORGANIZATIONAL RISK ASSESSMENT")
    print("-" * 70)

    all_users = [user1_stats, user2_stats, user1_stats, user2_stats, user1_stats]
    org_risk = grc.calculate_organizational_risk(all_users)

    print(f"\n🏢 Organization Risk Level: {org_risk['organizational_risk_level'].name}")
    print(f"   Total Users: {org_risk['total_users']}")
    print(f"   High-Risk Users: {org_risk['high_risk_users']} ({org_risk['high_risk_percentage']}%)")
    print(f"   Avg Click Rate: {org_risk['avg_click_rate']}%")
    print(f"   Avg Report Rate: {org_risk['avg_report_rate']}%")

    print("\n[3] COMPLIANCE MAPPING")
    print("-" * 70)

    simulation_data = {'simulations_run': 50}

    # NIST CSF
    print("\n📋 NIST Cybersecurity Framework:")
    nist_report = grc.generate_compliance_report(ComplianceFramework.NIST_CSF, simulation_data)
    print(f"   Compliance Score: {nist_report['compliance_score']}%")
    print(f"   Controls Addressed: {len(nist_report['controls_addressed'])}")

    # MITRE ATT&CK
    print("\n🎯 MITRE ATT&CK Framework:")
    mitre_report = grc.generate_compliance_report(ComplianceFramework.MITRE_ATTACK, simulation_data)
    print(f"   Techniques Covered: {len(mitre_report['controls_addressed'])}")
    for tech in mitre_report['controls_addressed'][:3]:
        print(f"   • {tech['technique_id']}: {tech['name']}")

    print("\n[4] EXECUTIVE SUMMARY")
    print("-" * 70)
    summary = grc.generate_executive_summary(org_risk, 50)
    print(summary)

    print("=" * 70)
    print("GRC MODULE DEMO COMPLETED")
    print("=" * 70)


if __name__ == "__main__":
    demo_grc_module()