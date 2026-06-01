"""
Reporting Module - Advanced Analytics and Visualization
Generates comprehensive reports with charts, trends, and insights
Integrates with GRC module for compliance reporting
"""

import matplotlib.pyplot as plt
import matplotlib.dates as mdates
from datetime import datetime, timedelta, timezone
import csv
import os
from typing import List, Dict
import json


class ReportingModule:
    """Generate comprehensive reports and visualizations for phishing simulations"""

    def __init__(self, output_dir='reports'):
        self.output_dir = output_dir
        if not os.path.exists(output_dir):
            os.makedirs(output_dir)

        # Set style for professional-looking charts
        plt.style.use('seaborn-v0_8-darkgrid')

    # ==========================================
    # VISUALIZATION - CLICK RATE TRENDS
    # ==========================================

    def generate_click_rate_trend(self, historical_data: List[Dict], filename='click_rate_trend.png'):
        """
        Generate line chart showing click rate trends over time
        historical_data format: [{'date': '2025-01-01', 'click_rate': 45.5}, ...]
        """
        if not historical_data:
            print("⚠️  No data available for trend chart")
            return None

        dates = [datetime.fromisoformat(d['date']) for d in historical_data]
        click_rates = [d['click_rate'] for d in historical_data]

        plt.figure(figsize=(12, 6))
        plt.plot(dates, click_rates, marker='o', linewidth=2, markersize=8, color='#e74c3c')
        plt.axhline(y=30, color='orange', linestyle='--', label='Warning Threshold (30%)')
        plt.axhline(y=50, color='red', linestyle='--', label='Critical Threshold (50%)')

        plt.title('Phishing Click Rate Trend Over Time', fontsize=16, fontweight='bold')
        plt.xlabel('Date', fontsize=12)
        plt.ylabel('Click Rate (%)', fontsize=12)
        plt.legend(loc='upper right')
        plt.grid(True, alpha=0.3)
        plt.xticks(rotation=45)
        plt.tight_layout()

        filepath = os.path.join(self.output_dir, filename)
        plt.savefig(filepath, dpi=300, bbox_inches='tight')
        plt.close()

        print(f"✅ Click rate trend chart saved: {filepath}")
        return filepath

    # ==========================================
    # VISUALIZATION - USER RISK DISTRIBUTION
    # ==========================================

    def generate_risk_distribution(self, risk_data: Dict, filename='risk_distribution.png'):
        """
        Generate pie chart showing distribution of users by risk level
        risk_data format: {'Critical': 5, 'High': 15, 'Medium': 30, 'Low': 50}
        """
        if not risk_data or sum(risk_data.values()) == 0:
            print("⚠️  No risk data available")
            return None

        labels = list(risk_data.keys())
        sizes = list(risk_data.values())
        colors = ['#e74c3c', '#e67e22', '#f39c12', '#3498db', '#2ecc71']
        explode = [0.1 if label == 'Critical' else 0 for label in labels]

        plt.figure(figsize=(10, 8))
        plt.pie(sizes, explode=explode, labels=labels, colors=colors[:len(labels)],
                autopct='%1.1f%%', shadow=True, startangle=90, textprops={'fontsize': 12})
        plt.title('User Risk Level Distribution', fontsize=16, fontweight='bold', pad=20)
        plt.axis('equal')

        filepath = os.path.join(self.output_dir, filename)
        plt.savefig(filepath, dpi=300, bbox_inches='tight')
        plt.close()

        print(f"✅ Risk distribution chart saved: {filepath}")
        return filepath

    # ==========================================
    # VISUALIZATION - SIMULATION PERFORMANCE
    # ==========================================

    def generate_simulation_comparison(self, simulation_results: List[Dict], filename='simulation_comparison.png'):
        """
        Generate bar chart comparing different simulation campaigns
        simulation_results format: [{'name': 'Campaign 1', 'clicked': 45, 'reported': 30, 'ignored': 25}, ...]
        """
        if not simulation_results:
            print("⚠️  No simulation data available")
            return None

        campaigns = [s['name'] for s in simulation_results]
        clicked = [s['clicked'] for s in simulation_results]
        reported = [s['reported'] for s in simulation_results]
        ignored = [s['ignored'] for s in simulation_results]

        x = range(len(campaigns))
        width = 0.25

        fig, ax = plt.subplots(figsize=(12, 7))

        ax.bar([i - width for i in x], clicked, width, label='Clicked Link', color='#e74c3c')
        ax.bar(x, reported, width, label='Reported Phishing', color='#2ecc71')
        ax.bar([i + width for i in x], ignored, width, label='Ignored', color='#95a5a6')

        ax.set_xlabel('Simulation Campaign', fontsize=12, fontweight='bold')
        ax.set_ylabel('Number of Users', fontsize=12, fontweight='bold')
        ax.set_title('Simulation Campaign Performance Comparison', fontsize=16, fontweight='bold')
        ax.set_xticks(x)
        ax.set_xticklabels(campaigns, rotation=45, ha='right')
        ax.legend()
        ax.grid(True, alpha=0.3, axis='y')

        plt.tight_layout()
        filepath = os.path.join(self.output_dir, filename)
        plt.savefig(filepath, dpi=300, bbox_inches='tight')
        plt.close()

        print(f"✅ Simulation comparison chart saved: {filepath}")
        return filepath

    # ==========================================
    # VISUALIZATION - DEPARTMENT HEATMAP
    # ==========================================

    def generate_department_heatmap(self, dept_data: Dict, filename='department_heatmap.png'):
        """
        Generate heatmap showing vulnerability by department
        dept_data format: {'IT': 15, 'Finance': 45, 'HR': 35, 'Sales': 60}
        """
        if not dept_data:
            print("⚠️  No department data available")
            return None

        departments = list(dept_data.keys())
        click_rates = list(dept_data.values())

        # Create color map based on risk
        colors = ['#2ecc71' if rate < 25 else '#f39c12' if rate < 50 else '#e74c3c' for rate in click_rates]

        fig, ax = plt.subplots(figsize=(12, 6))
        bars = ax.barh(departments, click_rates, color=colors)

        # Add value labels on bars
        for i, (bar, rate) in enumerate(zip(bars, click_rates)):
            ax.text(rate + 1, i, f'{rate}%', va='center', fontweight='bold')

        ax.set_xlabel('Click Rate (%)', fontsize=12, fontweight='bold')
        ax.set_ylabel('Department', fontsize=12, fontweight='bold')
        ax.set_title('Phishing Vulnerability by Department', fontsize=16, fontweight='bold')
        ax.axvline(x=30, color='orange', linestyle='--', alpha=0.5, label='Warning (30%)')
        ax.axvline(x=50, color='red', linestyle='--', alpha=0.5, label='Critical (50%)')
        ax.legend()
        ax.grid(True, alpha=0.3, axis='x')

        plt.tight_layout()
        filepath = os.path.join(self.output_dir, filename)
        plt.savefig(filepath, dpi=300, bbox_inches='tight')
        plt.close()

        print(f"✅ Department heatmap saved: {filepath}")
        return filepath

    # ==========================================
    # VISUALIZATION - IMPROVEMENT TRACKING
    # ==========================================

    def generate_improvement_chart(self, user_progress: List[Dict], filename='user_improvement.png'):
        """
        Track individual user improvement over time
        user_progress format: [{'simulation': 1, 'click_rate': 80}, {'simulation': 2, 'click_rate': 60}, ...]
        """
        if not user_progress:
            print("⚠️  No progress data available")
            return None

        simulations = [p['simulation'] for p in user_progress]
        click_rates = [p['click_rate'] for p in user_progress]

        plt.figure(figsize=(10, 6))
        plt.plot(simulations, click_rates, marker='o', linewidth=3, markersize=10, color='#3498db')
        plt.fill_between(simulations, click_rates, alpha=0.3, color='#3498db')

        plt.title('User Training Improvement Over Time', fontsize=16, fontweight='bold')
        plt.xlabel('Simulation Number', fontsize=12)
        plt.ylabel('Click Rate (%)', fontsize=12)
        plt.grid(True, alpha=0.3)
        plt.tight_layout()

        filepath = os.path.join(self.output_dir, filename)
        plt.savefig(filepath, dpi=300, bbox_inches='tight')
        plt.close()

        print(f"✅ Improvement chart saved: {filepath}")
        return filepath

    # ==========================================
    # CSV REPORTS
    # ==========================================

    def generate_user_report_csv(self, users_data: List[Dict], filename='user_report.csv'):
        """
        Generate detailed CSV report for all users
        users_data format: [{'user_id': 1, 'name': 'John', 'email': 'john@co.com', 'risk_level': 'HIGH', ...}, ...]
        """
        if not users_data:
            print("⚠️  No user data available")
            return None

        filepath = os.path.join(self.output_dir, filename)

        with open(filepath, 'w', newline='', encoding='utf-8') as f:
            if users_data:
                fieldnames = users_data[0].keys()
                writer = csv.DictWriter(f, fieldnames=fieldnames)
                writer.writeheader()
                writer.writerows(users_data)

        print(f"✅ User report CSV saved: {filepath}")
        return filepath

    def generate_simulation_report_csv(self, simulation_data: List[Dict], filename='simulation_report.csv'):
        """Generate CSV report for simulation campaigns"""
        if not simulation_data:
            print("⚠️  No simulation data available")
            return None

        filepath = os.path.join(self.output_dir, filename)

        with open(filepath, 'w', newline='', encoding='utf-8') as f:
            if simulation_data:
                fieldnames = simulation_data[0].keys()
                writer = csv.DictWriter(f, fieldnames=fieldnames)
                writer.writeheader()
                writer.writerows(simulation_data)

        print(f"✅ Simulation report CSV saved: {filepath}")
        return filepath

    # ==========================================
    # COMPREHENSIVE DASHBOARD REPORT
    # ==========================================

    def generate_dashboard_report(self, dashboard_data: Dict, filename='dashboard_report.txt'):
        """
        Generate comprehensive text-based dashboard report
        """
        filepath = os.path.join(self.output_dir, filename)

        with open(filepath, 'w', encoding='utf-8') as f:
            f.write("╔" + "═" * 68 + "╗\n")
            f.write("║" + " " * 15 + "PHISHING SIMULATION DASHBOARD" + " " * 24 + "║\n")
            f.write("╚" + "═" * 68 + "╝\n\n")

            f.write(f"📅 Report Generated: {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')}\n")
            f.write(f"📊 Reporting Period: {dashboard_data.get('period', 'Last 30 Days')}\n\n")

            f.write("=" * 70 + "\n")
            f.write("📈 OVERVIEW STATISTICS\n")
            f.write("=" * 70 + "\n")
            f.write(f"Total Users Trained:        {dashboard_data.get('total_users', 0)}\n")
            f.write(f"Total Simulations Sent:     {dashboard_data.get('total_simulations', 0)}\n")
            f.write(f"Average Click Rate:         {dashboard_data.get('avg_click_rate', 0)}%\n")
            f.write(f"Average Report Rate:        {dashboard_data.get('avg_report_rate', 0)}%\n")
            f.write(f"Improvement vs Last Period: {dashboard_data.get('improvement', 0)}%\n\n")

            f.write("=" * 70 + "\n")
            f.write("🎯 RISK BREAKDOWN\n")
            f.write("=" * 70 + "\n")
            risk_breakdown = dashboard_data.get('risk_breakdown', {})
            f.write(f"🔴 Critical Risk Users:     {risk_breakdown.get('critical', 0)}\n")
            f.write(f"🟠 High Risk Users:         {risk_breakdown.get('high', 0)}\n")
            f.write(f"🟡 Medium Risk Users:       {risk_breakdown.get('medium', 0)}\n")
            f.write(f"🟢 Low Risk Users:          {risk_breakdown.get('low', 0)}\n\n")

            f.write("=" * 70 + "\n")
            f.write("🏆 TOP PERFORMERS\n")
            f.write("=" * 70 + "\n")
            top_performers = dashboard_data.get('top_performers', [])
            for i, user in enumerate(top_performers[:5], 1):
                f.write(f"{i}. {user.get('name', 'Unknown')} - {user.get('report_rate', 0)}% report rate\n")

            f.write("\n" + "=" * 70 + "\n")
            f.write("⚠️  HIGH RISK USERS (NEED ATTENTION)\n")
            f.write("=" * 70 + "\n")
            high_risk_users = dashboard_data.get('high_risk_users', [])
            for i, user in enumerate(high_risk_users[:5], 1):
                f.write(f"{i}. {user.get('name', 'Unknown')} - {user.get('click_rate', 0)}% click rate\n")

            f.write("\n" + "=" * 70 + "\n")
            f.write("📋 RECOMMENDATIONS\n")
            f.write("=" * 70 + "\n")
            recommendations = dashboard_data.get('recommendations', [])
            for i, rec in enumerate(recommendations, 1):
                f.write(f"{i}. {rec}\n")

            f.write("\n" + "=" * 70 + "\n")

        print(f"✅ Dashboard report saved: {filepath}")
        return filepath

    # ==========================================
    # JSON EXPORT FOR API/WEB DASHBOARD
    # ==========================================

    def export_json_report(self, report_data: Dict, filename='report_data.json'):
        """Export report data as JSON for web dashboards or APIs"""
        filepath = os.path.join(self.output_dir, filename)

        with open(filepath, 'w', encoding='utf-8') as f:
            json.dump(report_data, f, indent=2, default=str)

        print(f"✅ JSON report exported: {filepath}")
        return filepath

    # ==========================================
    # EXECUTIVE SUMMARY PDF-READY FORMAT
    # ==========================================

    def generate_executive_summary(self, summary_data: Dict, filename='executive_summary.txt'):
        """Generate executive-level summary report"""
        filepath = os.path.join(self.output_dir, filename)

        with open(filepath, 'w', encoding='utf-8') as f:
            f.write("╔" + "═" * 68 + "╗\n")
            f.write("║" + " " * 18 + "EXECUTIVE SUMMARY" + " " * 33 + "║\n")
            f.write("║" + " " * 15 + "Phishing Awareness Program" + " " * 27 + "║\n")
            f.write("╚" + "═" * 68 + "╝\n\n")

            f.write(f"Date: {datetime.now(timezone.utc).strftime('%B %d, %Y')}\n\n")

            f.write("EXECUTIVE OVERVIEW\n")
            f.write("-" * 70 + "\n")
            f.write(summary_data.get('overview', 'No overview available') + "\n\n")

            f.write("KEY FINDINGS\n")
            f.write("-" * 70 + "\n")
            findings = summary_data.get('key_findings', [])
            for finding in findings:
                f.write(f"• {finding}\n")
            f.write("\n")

            f.write("RISK ASSESSMENT\n")
            f.write("-" * 70 + "\n")
            f.write(f"Overall Risk Level: {summary_data.get('risk_level', 'Unknown')}\n")
            f.write(f"Risk Score: {summary_data.get('risk_score', 0)}/100\n")
            f.write(f"Trend: {summary_data.get('trend', 'Stable')}\n\n")

            f.write("STRATEGIC RECOMMENDATIONS\n")
            f.write("-" * 70 + "\n")
            strategic_recs = summary_data.get('strategic_recommendations', [])
            for i, rec in enumerate(strategic_recs, 1):
                f.write(f"{i}. {rec}\n")
            f.write("\n")

            f.write("INVESTMENT PRIORITIES\n")
            f.write("-" * 70 + "\n")
            priorities = summary_data.get('investment_priorities', [])
            for priority in priorities:
                f.write(f"• {priority}\n")

            f.write("\n" + "=" * 70 + "\n")
            f.write("For detailed analysis and metrics, please refer to the full report.\n")
            f.write("=" * 70 + "\n")

        print(f"✅ Executive summary saved: {filepath}")
        return filepath

    # ==========================================
    # CONSOLIDATED REPORT GENERATION
    # ==========================================

    def generate_complete_report(self, all_data: Dict):
        """
        Generate all reports at once - charts, CSVs, and summaries
        Returns dictionary with all generated file paths
        """
        print("\n" + "=" * 70)
        print("GENERATING COMPREHENSIVE PHISHING SIMULATION REPORT")
        print("=" * 70 + "\n")

        generated_files = {}

        # Generate visualizations
        if 'historical_data' in all_data:
            generated_files['click_trend'] = self.generate_click_rate_trend(all_data['historical_data'])

        if 'risk_data' in all_data:
            generated_files['risk_distribution'] = self.generate_risk_distribution(all_data['risk_data'])

        if 'simulation_results' in all_data:
            generated_files['simulation_comparison'] = self.generate_simulation_comparison(
                all_data['simulation_results'])

        if 'department_data' in all_data:
            generated_files['department_heatmap'] = self.generate_department_heatmap(all_data['department_data'])

        if 'user_progress' in all_data:
            generated_files['improvement_chart'] = self.generate_improvement_chart(all_data['user_progress'])

        # Generate CSV reports
        if 'users_data' in all_data:
            generated_files['user_csv'] = self.generate_user_report_csv(all_data['users_data'])

        if 'simulation_data' in all_data:
            generated_files['simulation_csv'] = self.generate_simulation_report_csv(all_data['simulation_data'])

        # Generate text reports
        if 'dashboard_data' in all_data:
            generated_files['dashboard'] = self.generate_dashboard_report(all_data['dashboard_data'])

        if 'executive_summary' in all_data:
            generated_files['executive_summary'] = self.generate_executive_summary(all_data['executive_summary'])

        # Generate JSON export
        generated_files['json_export'] = self.export_json_report(all_data, 'complete_report_data.json')

        print("\n" + "=" * 70)
        print("REPORT GENERATION COMPLETED")
        print("=" * 70)
        print(f"\n📁 All reports saved to: {os.path.abspath(self.output_dir)}/")
        print(f"📊 Total files generated: {len([f for f in generated_files.values() if f is not None])}\n")

        return generated_files


# ==========================================
# DEMONSTRATION
# ==========================================

def demo_reporting_module():
    """Demonstrate reporting module capabilities"""
    print("=" * 70)
    print("REPORTING MODULE DEMONSTRATION")
    print("=" * 70 + "\n")

    reporter = ReportingModule()

    # Sample data for demonstrations

    # 1. Historical click rate data
    historical_data = [
        {'date': '2025-01-01', 'click_rate': 65.5},
        {'date': '2025-02-01', 'click_rate': 58.3},
        {'date': '2025-03-01', 'click_rate': 52.1},
        {'date': '2025-04-01', 'click_rate': 45.8},
        {'date': '2025-05-01', 'click_rate': 38.2},
        {'date': '2025-06-01', 'click_rate': 32.5},
    ]

    # 2. Risk distribution
    risk_data = {
        'Critical': 5,
        'High': 15,
        'Medium': 30,
        'Low': 40,
        'Minimal': 10
    }

    # 3. Simulation campaigns
    simulation_results = [
        {'name': 'Q1 Campaign', 'clicked': 45, 'reported': 30, 'ignored': 25},
        {'name': 'Q2 Campaign', 'clicked': 35, 'reported': 45, 'ignored': 20},
        {'name': 'Q3 Campaign', 'clicked': 25, 'reported': 55, 'ignored': 20},
    ]

    # 4. Department data
    department_data = {
        'IT': 15,
        'Finance': 45,
        'HR': 35,
        'Sales': 60,
        'Marketing': 40,
        'Operations': 28
    }

    # 5. User improvement
    user_progress = [
        {'simulation': 1, 'click_rate': 80},
        {'simulation': 2, 'click_rate': 65},
        {'simulation': 3, 'click_rate': 50},
        {'simulation': 4, 'click_rate': 35},
        {'simulation': 5, 'click_rate': 20},
    ]

    # 6. Dashboard data
    dashboard_data = {
        'period': 'Last 90 Days',
        'total_users': 100,
        'total_simulations': 300,
        'avg_click_rate': 35.5,
        'avg_report_rate': 45.2,
        'improvement': 15.3,
        'risk_breakdown': {
            'critical': 5,
            'high': 15,
            'medium': 30,
            'low': 40,
            'minimal': 10
        },
        'top_performers': [
            {'name': 'Alice Johnson', 'report_rate': 95},
            {'name': 'Bob Smith', 'report_rate': 90},
            {'name': 'Carol White', 'report_rate': 88},
        ],
        'high_risk_users': [
            {'name': 'Dave Brown', 'click_rate': 85},
            {'name': 'Eve Davis', 'click_rate': 78},
        ],
        'recommendations': [
            'Increase training frequency for high-risk users',
            'Deploy additional email security controls',
            'Implement MFA across all systems'
        ]
    }

    # 7. Executive summary data
    executive_summary = {
        'overview': 'The phishing awareness program has shown significant improvement over the past quarter, with click rates decreasing by 15% and reporting rates increasing by 20%.',
        'key_findings': [
            'Overall phishing susceptibility decreased by 15.3%',
            'Sales department shows highest vulnerability (60% click rate)',
            'IT department demonstrates best practices (15% click rate)',
            'User reporting behavior improved significantly'
        ],
        'risk_level': 'MEDIUM',
        'risk_score': 45,
        'trend': 'Improving',
        'strategic_recommendations': [
            'Focus intensive training on Sales and Finance departments',
            'Expand simulation frequency from quarterly to monthly',
            'Implement gamification to increase engagement'
        ],
        'investment_priorities': [
            'Advanced email security gateway',
            'Security awareness platform subscription',
            'Dedicated security training staff'
        ]
    }

    # Generate individual reports
    print("[1] Generating Click Rate Trend Chart...")
    reporter.generate_click_rate_trend(historical_data)

    print("\n[2] Generating Risk Distribution Chart...")
    reporter.generate_risk_distribution(risk_data)

    print("\n[3] Generating Simulation Comparison Chart...")
    reporter.generate_simulation_comparison(simulation_results)

    print("\n[4] Generating Department Heatmap...")
    reporter.generate_department_heatmap(department_data)

    print("\n[5] Generating User Improvement Chart...")
    reporter.generate_improvement_chart(user_progress)

    print("\n[6] Generating Dashboard Report...")
    reporter.generate_dashboard_report(dashboard_data)

    print("\n[7] Generating Executive Summary...")
    reporter.generate_executive_summary(executive_summary)

    print("\n[8] Generating Complete Report Package...")
    all_data = {
        'historical_data': historical_data,
        'risk_data': risk_data,
        'simulation_results': simulation_results,
        'department_data': department_data,
        'user_progress': user_progress,
        'dashboard_data': dashboard_data,
        'executive_summary': executive_summary
    }

    generated_files = reporter.generate_complete_report(all_data)

    print("\n" + "=" * 70)
    print("REPORTING MODULE DEMO COMPLETED")
    print("=" * 70)
    print(f"\n✅ All reports generated successfully!")
    print(f"📂 Check the 'reports/' directory for all generated files\n")


if __name__ == "__main__":
    demo_reporting_module()