"""
Phishing Awareness Training Platform - Complete Flask Application
Integrates all modules with API routes
"""

from flask import Flask, render_template, request, jsonify, session, redirect, url_for, send_file
from flask_cors import CORS
from datetime import datetime, timedelta
import secrets
import json
import os
import logging

# Import configuration
from config import get_config, create_directories

# Import custom modules
from database_module import PhishingDatabase
from crypto_module import CryptoModule
from grc_module import GRCModule, RiskLevel
from reporting import ReportingModule
from email_simulation_module import EmailSimulationModule
from url_analysis import analyze_url_api
from content_analysis import analyze_content_api
from imap_module import EmailProtocolAnalyzer

# Initialize Flask app
app = Flask(__name__)

# Load configuration
config = get_config()
app.config.from_object(config)
app.secret_key = config.SECRET_KEY

# Enable CORS
CORS(app)

# Setup logging
logging.basicConfig(
    level=getattr(logging, config.LOG_LEVEL),
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler(config.LOG_FILE),
        logging.StreamHandler()
    ]
)
logger = logging.getLogger(__name__)

# Create necessary directories
create_directories()

# Initialize modules with configuration
try:
    db = PhishingDatabase(config.get_db_config())
    crypto = CryptoModule()
    grc = GRCModule()
    reporter = ReportingModule(config.REPORT_OUTPUT_DIR)
    email_sim = EmailSimulationModule(crypto, db, config.get_smtp_config())
    email_analyzer = EmailProtocolAnalyzer()

    logger.info("✅ All modules initialized successfully")
except Exception as e:
    logger.error(f"❌ Module initialization failed: {e}")
    raise

# ==========================================
# AUTHENTICATION ROUTES
# ==========================================

@app.route('/')
def index():
    """Home page"""
    if 'user_id' in session:
        return redirect(url_for('dashboard'))
    return render_template('index.html')


# Replace the existing login route in app.py with this:

@app.route('/login', methods=['GET', 'POST'])
def login():
    """User login with role-based redirection"""
    if request.method == 'POST':
        data = request.json if request.is_json else request.form
        email = data.get('email')
        password = data.get('password')

        # Validate input
        if not email or not password:
            if request.is_json:
                return jsonify({'success': False, 'error': 'Email and password are required'}), 400
            return render_template('login.html', error='Email and password are required')

        # Authenticate user
        user = db.authenticate_user(email, password)

        if user:
            # Set session variables
            session['user_id'] = user['user_id']
            session['email'] = user['email']
            session['role'] = user['role']
            session['name'] = user['name']

            # Log the login
            db.log_audit(user['user_id'], 'login', f"User logged in successfully", request.remote_addr)

            # Determine redirect based on role
            if user['role'] == 'admin':
                redirect_url = url_for('admin_dashboard')
            else:
                redirect_url = url_for('dashboard')

            # Return appropriate response
            if request.is_json:
                return jsonify({
                    'success': True,
                    'redirect': redirect_url,
                    'role': user['role'],
                    'message': f"Welcome back, {user['name']}!"
                })
            else:
                return redirect(redirect_url)
        else:
            # Authentication failed
            db.log_audit(None, 'login_failed', f"Failed login attempt for {email}", request.remote_addr)

            if request.is_json:
                return jsonify({'success': False, 'error': 'Invalid email or password'}), 401
            else:
                return render_template('login.html', error='Invalid email or password')

    # GET request - show login form
    return render_template('login.html')


# Add this helper route to check authentication
@app.route('/api/check-auth')
def check_auth():
    """Check if user is authenticated"""
    if 'user_id' in session:
        return jsonify({
            'authenticated': True,
            'user_id': session['user_id'],
            'email': session['email'],
            'role': session['role'],
            'name': session.get('name', 'User')
        })
    else:
        return jsonify({'authenticated': False}), 401


@app.route('/register', methods=['GET', 'POST'])
def register():
    """User registration"""
    if request.method == 'POST':
        data = request.json if request.is_json else request.form

        name = data.get('name')
        email = data.get('email')
        password = data.get('password')
        department = data.get('department', 'General')

        # Validate input
        if not name or not email or not password:
            if request.is_json:
                return jsonify({'success': False, 'error': 'All fields are required'}), 400
            return render_template('register.html', error='All fields are required')

        # Hash password
        from crypto_module import CryptoModule
        crypto = CryptoModule()
        hashed_password = crypto.hash_password(password)

        # Create user
        user_id = db.create_user(email, name, hashed_password, department, 'user')

        if user_id:
            db.log_audit(user_id, 'user_registered', 'New user registered', request.remote_addr)

            if request.is_json:
                return jsonify({'success': True, 'redirect': url_for('login') + '?registered=true'})
            else:
                return redirect(url_for('login') + '?registered=true')
        else:
            error_msg = 'Email already exists or registration failed'
            if request.is_json:
                return jsonify({'success': False, 'error': error_msg}), 400
            return render_template('register.html', error=error_msg)

    # GET request - show registration form
    return render_template('register.html')

@app.route('/logout')
def logout():
    """User logout"""
    if 'user_id' in session:
        db.log_audit(session['user_id'], 'logout', 'User logged out', request.remote_addr)
    session.clear()
    return redirect(url_for('index'))

# ==========================================
# DASHBOARD ROUTES
# ==========================================
@app.route('/dashboard')
def dashboard():
    """User dashboard"""
    if 'user_id' not in session:
        return redirect(url_for('login') + '?error=unauthorized')

    user_id = session['user_id']
    user = db.get_user(user_id)

    if not user:
        session.clear()
        return redirect(url_for('login') + '?error=invalid')

    stats = db.get_user_stats(user_id)
    recent_sims = db.get_user_simulations(user_id, limit=5)

    # Calculate risk assessment
    from grc_module import GRCModule
    grc = GRCModule()
    risk_assessment = grc.calculate_user_risk_score(stats)

    return render_template('dashboard.html',
                           user=user,
                           stats=stats,
                           recent_sims=recent_sims,
                           risk=risk_assessment)


# Update admin dashboard route
@app.route('/admin/dashboard')
def admin_dashboard():
    """Admin dashboard - restricted to admin users only"""
    if 'user_id' not in session:
        return redirect(url_for('login') + '?error=unauthorized')

    if session.get('role') != 'admin':
        return redirect(url_for('dashboard'))  # Redirect regular users to their dashboard

    # Get organizational statistics
    all_user_stats = db.get_all_users_stats()

    from grc_module import GRCModule
    grc = GRCModule()
    org_risk = grc.calculate_organizational_risk(all_user_stats)

    dept_stats = db.get_department_stats()
    risk_dist = db.get_risk_distribution()
    total_sims = db.get_total_simulations()

    return render_template('admin_dashboard.html',
                           org_risk=org_risk,
                           dept_stats=dept_stats,
                           risk_dist=risk_dist,
                           total_sims=total_sims)

# ==========================================
# URL ANALYSIS API
# ==========================================

@app.route('/api/analyze-url', methods=['POST'])
def analyze_url():
    """API endpoint for URL analysis"""
    data = request.json
    url = data.get('url')

    if not url:
        return jsonify({'error': 'URL is required'}), 400

    try:
        result = analyze_url_api(url)

        # Log the analysis
        if 'user_id' in session:
            db.log_audit(session['user_id'], 'url_analysis',
                        f"Analyzed URL: {url[:100]}", request.remote_addr)

        return jsonify(result)
    except Exception as e:
        logger.error(f"URL analysis error: {e}")
        return jsonify({'error': str(e)}), 500

# ==========================================
# CONTENT ANALYSIS API
# ==========================================

@app.route('/api/analyze-content', methods=['POST'])
def analyze_content():
    """API endpoint for content analysis"""
    data = request.json
    content = data.get('content')

    if not content:
        return jsonify({'error': 'Content is required'}), 400

    try:
        result = analyze_content_api(content)

        # Log the analysis
        if 'user_id' in session:
            db.log_audit(session['user_id'], 'content_analysis',
                        'Analyzed email content', request.remote_addr)

        return jsonify(result)
    except Exception as e:
        logger.error(f"Content analysis error: {e}")
        return jsonify({'error': str(e)}), 500

# ==========================================
# SIMULATION TRACKING
# ==========================================

@app.route('/track/<token>')
def track_simulation(token):
    """Track phishing simulation link click"""
    try:
        token_data, status = crypto.verify_tracking_token(token)

        if token_data:
            user_id = token_data['user_id']
            sim_id = token_data['simulation_id']

            # Log the click
            db.log_response(
                sim_id=sim_id,
                action_type='clicked',
                details='User clicked phishing link',
                ip_address=request.remote_addr,
                user_agent=request.user_agent.string
            )

            # Get learning points for this simulation
            learning_points = email_sim.get_learning_points(sim_id)

            return render_template('simulation_feedback.html',
                                 learning_points=learning_points,
                                 sim_id=sim_id)
        else:
            return render_template('error.html',
                                 message='Invalid or expired simulation link'), 400

    except Exception as e:
        logger.error(f"Tracking error: {e}")
        return render_template('error.html', message='Tracking failed'), 500

@app.route('/report-phishing/<token>')
def report_phishing(token):
    """User reports phishing email"""
    try:
        token_data, status = crypto.verify_tracking_token(token)

        if token_data:
            sim_id = token_data['simulation_id']

            db.log_response(
                sim_id=sim_id,
                action_type='reported',
                details='User correctly reported phishing email',
                ip_address=request.remote_addr
            )

            return render_template('report_success.html',
                                 message='Great job! You correctly identified a phishing attempt.')
        else:
            return render_template('error.html',
                                 message='Invalid or expired link'), 400

    except Exception as e:
        logger.error(f"Report error: {e}")
        return render_template('error.html', message='Report failed'), 500

# ==========================================
# TRAINING MODULE ROUTES
# ==========================================

@app.route('/training')
def training_modules():
    """List training modules"""
    if 'user_id' not in session:
        return redirect(url_for('login'))

    modules = db.get_training_modules()
    completed = db.get_completed_training(session['user_id'])

    return render_template('training.html',
                         modules=modules,
                         completed=completed)

@app.route('/training/<int:module_id>')
def training_module(module_id):
    """View specific training module"""
    if 'user_id' not in session:
        return redirect(url_for('login'))

    module = db.get_training_module(module_id)

    if not module:
        return render_template('error.html', message='Module not found'), 404

    return render_template('training_module.html', module=module)

@app.route('/api/complete-training', methods=['POST'])
def complete_training():
    """Mark training module as complete"""
    if 'user_id' not in session:
        return jsonify({'error': 'Not authenticated'}), 401

    data = request.json
    module_id = data.get('module_id')
    score = data.get('score', 0)
    time_taken = data.get('time_taken', 0)

    success = db.record_training_completion(
        session['user_id'],
        module_id,
        score,
        time_taken
    )

    if success:
        db.log_audit(session['user_id'], 'training_completed',
                    f"Completed module {module_id} with score {score}",
                    request.remote_addr)
        return jsonify({'success': True})
    else:
        return jsonify({'error': 'Failed to record completion'}), 500

# ==========================================
# ADMIN - SIMULATION MANAGEMENT
# ==========================================

@app.route('/admin/simulations')
def admin_simulations():
    """Manage simulations"""
    if 'user_id' not in session or session.get('role') != 'admin':
        return redirect(url_for('login'))

    templates = email_sim.get_template_variations()

    return render_template('admin_simulations.html', templates=templates)

@app.route('/api/admin/send-simulation', methods=['POST'])
def send_simulation():
    """Send simulation to users"""
    if 'user_id' not in session or session.get('role') != 'admin':
        return jsonify({'error': 'Unauthorized'}), 403

    data = request.json
    template_name = data.get('template')
    target_users = data.get('users', [])
    target_department = data.get('department')

    try:
        if target_department:
            result = email_sim.send_department_simulation(target_department, template_name)
        elif target_users:
            result = email_sim.send_batch_simulation(target_users, template_name)
        else:
            return jsonify({'error': 'No targets specified'}), 400

        db.log_audit(session['user_id'], 'simulation_sent',
                    f"Sent {template_name} to {len(result['success'])} users",
                    request.remote_addr)

        return jsonify(result)
    except Exception as e:
        logger.error(f"Simulation send error: {e}")
        return jsonify({'error': str(e)}), 500

# ==========================================
# ADMIN - REPORTING
# ==========================================

@app.route('/admin/reports')
def admin_reports():
    """View reports"""
    if 'user_id' not in session or session.get('role') != 'admin':
        return redirect(url_for('login'))

    return render_template('admin_reports.html')

@app.route('/api/admin/generate-report', methods=['POST'])
def generate_report():
    """Generate comprehensive report"""
    if 'user_id' not in session or session.get('role') != 'admin':
        return jsonify({'error': 'Unauthorized'}), 403

    try:
        # Gather all data
        all_user_stats = db.get_all_users_stats()
        org_risk = grc.calculate_organizational_risk(all_user_stats)
        dept_stats = db.get_department_stats()
        risk_dist = db.get_risk_distribution()
        historical_data = db.get_historical_click_rates(days=180)
        simulation_results = db.get_simulation_results()

        # Prepare data for reporting
        report_data = {
            'historical_data': historical_data,
            'risk_data': risk_dist,
            'simulation_results': simulation_results,
            'department_data': dept_stats,
            'dashboard_data': {
                'period': 'Last 90 Days',
                'total_users': len(all_user_stats),
                'total_simulations': db.get_total_simulations(),
                'avg_click_rate': org_risk['avg_click_rate'],
                'avg_report_rate': org_risk['avg_report_rate'],
                'risk_breakdown': risk_dist
            }
        }

        # Generate reports
        generated_files = reporter.generate_complete_report(report_data)

        db.log_audit(session['user_id'], 'report_generated',
                    'Generated comprehensive report', request.remote_addr)

        return jsonify({
            'success': True,
            'files': [f for f in generated_files.values() if f]
        })

    except Exception as e:
        logger.error(f"Report generation error: {e}")
        return jsonify({'error': str(e)}), 500

@app.route('/download-report/<filename>')
def download_report(filename):
    """Download report file"""
    if 'user_id' not in session or session.get('role') != 'admin':
        return redirect(url_for('login'))

    try:
        filepath = os.path.join(config.REPORT_OUTPUT_DIR, filename)
        return send_file(filepath, as_attachment=True)
    except Exception as e:
        logger.error(f"Download error: {e}")
        return render_template('error.html', message='File not found'), 404

# ==========================================
# EMAIL PROTOCOL EDUCATION
# ==========================================

@app.route('/learn/email-protocols')
def email_protocols():
    """Educational page about email authentication"""
    if 'user_id' not in session:
        return redirect(url_for('login'))

    protocols = email_analyzer.demonstrate_email_protocols()
    examples = email_analyzer.generate_training_email_examples()

    return render_template('email_protocols.html',
                         protocols=protocols,
                         examples=examples)

# ==========================================
# API - USER STATS
# ==========================================

@app.route('/api/user/stats')
def get_user_stats():
    """Get current user statistics"""
    if 'user_id' not in session:
        return jsonify({'error': 'Not authenticated'}), 401

    stats = db.get_user_stats(session['user_id'])
    risk = grc.calculate_user_risk_score(stats)

    return jsonify({
        'stats': stats,
        'risk': {
            'level': risk['risk_level'].name,
            'score': risk['risk_score'],
            'click_rate': risk['click_rate'],
            'report_rate': risk['report_rate']
        }
    })

# ==========================================
# ERROR HANDLERS
# ==========================================

@app.errorhandler(404)
def not_found(error):
    return render_template('error.html', message='Page not found'), 404

@app.errorhandler(500)
def internal_error(error):
    logger.error(f"Internal error: {error}")
    return render_template('error.html', message='Internal server error'), 500

# ==========================================
# RUN APPLICATION
# ==========================================

if __name__ == '__main__':
    print("=" * 70)
    print("PHISHING AWARENESS TRAINING PLATFORM")
    print("=" * 70)
    print(f"Environment: {os.getenv('FLASK_ENV', 'development')}")
    print(f"Debug Mode: {config.DEBUG}")
    print(f"Host: {config.HOST}:{config.PORT}")
    print("=" * 70)

    app.run(
        host=config.HOST,
        port=config.PORT,
        debug=config.DEBUG
    )