"""
MySQL Database Module for Phishing Training Platform
Replaces PostgreSQL with MySQL for better compatibility
"""

import mysql.connector
from mysql.connector import Error
from typing import Dict, List, Optional
from datetime import datetime, timedelta


class PhishingDatabase:
    """Manages all database operations with MySQL"""

    def __init__(self, db_config=None):
        """
        Initialize MySQL database connection
        db_config: {'host': 'localhost', 'user': 'root', 'password': 'pass', 'database': 'phishing_training'}
        """
        if db_config is None:
            db_config = {
                'host': 'localhost',
                'port': 3306,
                'user': 'Phsh',
                'password': 'password',
                'database': 'phishing_training'
            }

        try:
            self.connection = mysql.connector.connect(**db_config)
            self.connection.autocommit = False
            print("✅ Successfully connected to MySQL database")
            self.create_tables()
        except Error as e:
            print(f"❌ Error connecting to MySQL: {e}")
            raise

    def create_tables(self):
        """Create all necessary tables"""
        cursor = self.connection.cursor()

        try:
            # Users table
            cursor.execute('''
                           CREATE TABLE IF NOT EXISTS users
                           (
                               user_id
                               INT
                               AUTO_INCREMENT
                               PRIMARY
                               KEY,
                               email
                               VARCHAR
                           (
                               255
                           ) UNIQUE NOT NULL,
                               name VARCHAR
                           (
                               255
                           ) NOT NULL,
                               password_hash VARCHAR
                           (
                               255
                           ) NOT NULL,
                               department VARCHAR
                           (
                               100
                           ) DEFAULT 'General',
                               role ENUM
                           (
                               'user',
                               'admin'
                           ) DEFAULT 'user',
                               created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                               last_login TIMESTAMP NULL,
                               INDEX idx_email
                           (
                               email
                           ),
                               INDEX idx_department
                           (
                               department
                           )
                               )
                           ''')

            # Simulations table
            cursor.execute('''
                           CREATE TABLE IF NOT EXISTS simulations
                           (
                               sim_id
                               INT
                               AUTO_INCREMENT
                               PRIMARY
                               KEY,
                               user_id
                               INT
                               NOT
                               NULL,
                               simulation_type
                               VARCHAR
                           (
                               100
                           ) NOT NULL,
                               template_id INT,
                               sent_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                               opened BOOLEAN DEFAULT FALSE,
                               clicked_link BOOLEAN DEFAULT FALSE,
                               reported BOOLEAN DEFAULT FALSE,
                               response_time INT,
                               difficulty_level ENUM
                           (
                               'easy',
                               'medium',
                               'hard'
                           ) DEFAULT 'medium',
                               FOREIGN KEY
                           (
                               user_id
                           ) REFERENCES users
                           (
                               user_id
                           ) ON DELETE CASCADE,
                               INDEX idx_user_id
                           (
                               user_id
                           ),
                               INDEX idx_sent_at
                           (
                               sent_at
                           )
                               )
                           ''')

            # User responses table
            cursor.execute('''
                           CREATE TABLE IF NOT EXISTS responses
                           (
                               response_id
                               INT
                               AUTO_INCREMENT
                               PRIMARY
                               KEY,
                               sim_id
                               INT
                               NOT
                               NULL,
                               action_type
                               VARCHAR
                           (
                               50
                           ) NOT NULL,
                               action_time TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                               details TEXT,
                               ip_address VARCHAR
                           (
                               45
                           ),
                               user_agent TEXT,
                               FOREIGN KEY
                           (
                               sim_id
                           ) REFERENCES simulations
                           (
                               sim_id
                           ) ON DELETE CASCADE,
                               INDEX idx_sim_id
                           (
                               sim_id
                           ),
                               INDEX idx_action_time
                           (
                               action_time
                           )
                               )
                           ''')

            # Training modules table
            cursor.execute('''
                           CREATE TABLE IF NOT EXISTS training_modules
                           (
                               module_id
                               INT
                               AUTO_INCREMENT
                               PRIMARY
                               KEY,
                               title
                               VARCHAR
                           (
                               255
                           ) NOT NULL,
                               description TEXT,
                               content TEXT,
                               difficulty ENUM
                           (
                               'beginner',
                               'intermediate',
                               'advanced'
                           ) DEFAULT 'beginner',
                               estimated_time INT,
                               created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                               )
                           ''')

            # Training completions table
            cursor.execute('''
                           CREATE TABLE IF NOT EXISTS training_completions
                           (
                               completion_id
                               INT
                               AUTO_INCREMENT
                               PRIMARY
                               KEY,
                               user_id
                               INT
                               NOT
                               NULL,
                               module_id
                               INT
                               NOT
                               NULL,
                               completed_at
                               TIMESTAMP
                               DEFAULT
                               CURRENT_TIMESTAMP,
                               score
                               INT,
                               time_taken
                               INT,
                               FOREIGN
                               KEY
                           (
                               user_id
                           ) REFERENCES users
                           (
                               user_id
                           ) ON DELETE CASCADE,
                               FOREIGN KEY
                           (
                               module_id
                           ) REFERENCES training_modules
                           (
                               module_id
                           )
                             ON DELETE CASCADE,
                               INDEX idx_user_module
                           (
                               user_id,
                               module_id
                           )
                               )
                           ''')

            # Email templates table
            cursor.execute('''
                           CREATE TABLE IF NOT EXISTS email_templates
                           (
                               template_id
                               INT
                               AUTO_INCREMENT
                               PRIMARY
                               KEY,
                               name
                               VARCHAR
                           (
                               255
                           ) NOT NULL,
                               subject VARCHAR
                           (
                               500
                           ) NOT NULL,
                               body TEXT NOT NULL,
                               category VARCHAR
                           (
                               100
                           ),
                               difficulty ENUM
                           (
                               'easy',
                               'medium',
                               'hard'
                           ) DEFAULT 'medium',
                               indicators JSON,
                               created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                               active BOOLEAN DEFAULT TRUE
                               )
                           ''')

            # Audit logs table
            cursor.execute('''
                           CREATE TABLE IF NOT EXISTS audit_logs
                           (
                               log_id
                               INT
                               AUTO_INCREMENT
                               PRIMARY
                               KEY,
                               user_id
                               INT,
                               action
                               VARCHAR
                           (
                               100
                           ) NOT NULL,
                               details TEXT,
                               ip_address VARCHAR
                           (
                               45
                           ),
                               timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                               FOREIGN KEY
                           (
                               user_id
                           ) REFERENCES users
                           (
                               user_id
                           ) ON DELETE SET NULL,
                               INDEX idx_timestamp
                           (
                               timestamp
                           )
                               )
                           ''')

            self.connection.commit()
            print("✅ Database tables created successfully")

            # Insert default admin user if not exists
            self._create_default_admin()

        except Error as e:
            self.connection.rollback()
            print(f"❌ Error creating tables: {e}")
            raise

    def _create_default_admin(self):
        """Create default admin user"""
        cursor = self.connection.cursor()

        # Check if admin exists
        cursor.execute("SELECT user_id FROM users WHERE email = 'admin@company.com'")
        if cursor.fetchone() is None:
            from crypto_module import CryptoModule
            crypto = CryptoModule()
            hashed_pw = crypto.hash_password('admin123')

            cursor.execute('''
                           INSERT INTO users (email, name, password_hash, department, role)
                           VALUES (%s, %s, %s, %s, %s)
                           ''', ('admin@company.com', 'Administrator', hashed_pw, 'IT', 'admin'))

            self.connection.commit()
            print("✅ Default admin user created (admin@company.com / admin123)")

    # ==========================================
    # USER MANAGEMENT
    # ==========================================

    def create_user(self, email: str, name: str, password_hash: str,
                    department: str = 'General', role: str = 'user') -> Optional[int]:
        """Create new user"""
        cursor = self.connection.cursor()
        try:
            cursor.execute('''
                           INSERT INTO users (email, name, password_hash, department, role)
                           VALUES (%s, %s, %s, %s, %s)
                           ''', (email, name, password_hash, department, role))

            self.connection.commit()
            return cursor.lastrowid
        except Error as e:
            self.connection.rollback()
            print(f"❌ Error creating user: {e}")
            return None

    def authenticate_user(self, email: str, password: str) -> Optional[Dict]:
        """Authenticate user and return user data"""
        cursor = self.connection.cursor(dictionary=True)

        try:
            cursor.execute('SELECT * FROM users WHERE email = %s', (email,))
            user = cursor.fetchone()

            if user:
                from crypto_module import CryptoModule
                crypto = CryptoModule()

                if crypto.verify_password(password, user['password_hash']):
                    # Update last login
                    cursor.execute(
                        'UPDATE users SET last_login = NOW() WHERE user_id = %s',
                        (user['user_id'],)
                    )
                    self.connection.commit()
                    return user

            return None
        except Error as e:
            print(f"❌ Authentication error: {e}")
            return None

    def get_user(self, user_id: int) -> Optional[Dict]:
        """Get user by ID"""
        cursor = self.connection.cursor(dictionary=True)
        cursor.execute('SELECT * FROM users WHERE user_id = %s', (user_id,))
        return cursor.fetchone()

    def update_user(self, user_id: int, **kwargs) -> bool:
        """Update user information"""
        cursor = self.connection.cursor()

        allowed_fields = ['name', 'department', 'role']
        updates = []
        values = []

        for field, value in kwargs.items():
            if field in allowed_fields:
                updates.append(f"{field} = %s")
                values.append(value)

        if not updates:
            return False

        values.append(user_id)
        query = f"UPDATE users SET {', '.join(updates)} WHERE user_id = %s"

        try:
            cursor.execute(query, values)
            self.connection.commit()
            return True
        except Error as e:
            self.connection.rollback()
            print(f"❌ Error updating user: {e}")
            return False

    # ==========================================
    # SIMULATION MANAGEMENT
    # ==========================================

    def log_simulation(self, user_id: int, sim_type: str, template_id: int = None,
                       difficulty: str = 'medium') -> Optional[int]:
        """Log new simulation"""
        cursor = self.connection.cursor()
        try:
            cursor.execute('''
                           INSERT INTO simulations (user_id, simulation_type, template_id, difficulty_level)
                           VALUES (%s, %s, %s, %s)
                           ''', (user_id, sim_type, template_id, difficulty))

            self.connection.commit()
            return cursor.lastrowid
        except Error as e:
            self.connection.rollback()
            print(f"❌ Error logging simulation: {e}")
            return None

    def log_response(self, sim_id: int, action_type: str, details: str = None,
                     ip_address: str = None, user_agent: str = None):
        """Log user response to simulation"""
        cursor = self.connection.cursor()

        try:
            cursor.execute('''
                           INSERT INTO responses (sim_id, action_type, details, ip_address, user_agent)
                           VALUES (%s, %s, %s, %s, %s)
                           ''', (sim_id, action_type, details, ip_address, user_agent))

            # Update simulation record
            if action_type == 'opened':
                cursor.execute('UPDATE simulations SET opened = TRUE WHERE sim_id = %s', (sim_id,))
            elif action_type == 'clicked':
                cursor.execute('UPDATE simulations SET clicked_link = TRUE WHERE sim_id = %s', (sim_id,))
            elif action_type == 'reported':
                cursor.execute('UPDATE simulations SET reported = TRUE WHERE sim_id = %s', (sim_id,))

            self.connection.commit()
        except Error as e:
            self.connection.rollback()
            print(f"❌ Error logging response: {e}")

    def get_user_simulations(self, user_id: int, limit: int = 50) -> List[Dict]:
        """Get simulation history for user"""
        cursor = self.connection.cursor(dictionary=True)

        cursor.execute('''
                       SELECT *
                       FROM simulations
                       WHERE user_id = %s
                       ORDER BY sent_at DESC
                           LIMIT %s
                       ''', (user_id, limit))

        return cursor.fetchall()

    def get_simulation(self, sim_id: int) -> Optional[Dict]:
        """Get simulation details"""
        cursor = self.connection.cursor(dictionary=True)
        cursor.execute('SELECT * FROM simulations WHERE sim_id = %s', (sim_id,))
        return cursor.fetchone()

    # ==========================================
    # STATISTICS & ANALYTICS
    # ==========================================

    def get_user_stats(self, user_id: int) -> Dict:
        """Get comprehensive user statistics"""
        cursor = self.connection.cursor(dictionary=True)

        cursor.execute('''
                       SELECT COUNT(*)                                             as total_simulations,
                              SUM(CASE WHEN clicked_link = TRUE THEN 1 ELSE 0 END) as clicked_count,
                              SUM(CASE WHEN reported = TRUE THEN 1 ELSE 0 END)     as reported_count,
                              SUM(CASE WHEN opened = TRUE THEN 1 ELSE 0 END)       as opened_count
                       FROM simulations
                       WHERE user_id = %s
                       ''', (user_id,))

        row = cursor.fetchone()

        # Calculate recent clicks (last 30 days)
        cursor.execute('''
                       SELECT COUNT(*) as recent_clicks
                       FROM simulations
                       WHERE user_id = %s
                         AND clicked_link = TRUE
                         AND sent_at >= DATE_SUB(NOW(), INTERVAL 30 DAY)
                       ''', (user_id,))

        recent = cursor.fetchone()

        total = row['total_simulations'] or 0
        clicked = row['clicked_count'] or 0
        reported = row['reported_count'] or 0

        return {
            'total_simulations': total,
            'clicked_count': clicked,
            'reported_count': reported,
            'opened_count': row['opened_count'] or 0,
            'recent_clicks': recent['recent_clicks'] or 0,
            'click_rate': (clicked / total * 100) if total > 0 else 0,
            'report_rate': (reported / total * 100) if total > 0 else 0
        }

    def get_all_users_stats(self) -> List[Dict]:
        """Get statistics for all users"""
        cursor = self.connection.cursor(dictionary=True)

        cursor.execute('SELECT user_id FROM users WHERE role = "user"')
        users = cursor.fetchall()

        return [self.get_user_stats(user['user_id']) for user in users]

    def get_department_stats(self) -> Dict:
        """Get click rates by department"""
        cursor = self.connection.cursor(dictionary=True)

        cursor.execute('''
                       SELECT u.department,
                              COUNT(s.sim_id)                                        as total_sims,
                              SUM(CASE WHEN s.clicked_link = TRUE THEN 1 ELSE 0 END) as clicks
                       FROM users u
                                LEFT JOIN simulations s ON u.user_id = s.user_id
                       WHERE u.role = 'user'
                       GROUP BY u.department
                       ''')

        results = cursor.fetchall()
        dept_stats = {}

        for row in results:
            dept = row['department']
            total = row['total_sims'] or 0
            clicks = row['clicks'] or 0
            dept_stats[dept] = (clicks / total * 100) if total > 0 else 0

        return dept_stats

    def get_risk_distribution(self) -> Dict:
        """Get distribution of users by risk level"""
        all_stats = self.get_all_users_stats()

        from grc_module import GRCModule, RiskLevel
        grc = GRCModule()

        distribution = {
            'Critical': 0,
            'High': 0,
            'Medium': 0,
            'Low': 0,
            'Minimal': 0
        }

        for stats in all_stats:
            risk = grc.calculate_user_risk_score(stats)
            level = risk['risk_level'].name
            distribution[level] = distribution.get(level, 0) + 1

        return distribution

    def get_historical_click_rates(self, days: int = 180) -> List[Dict]:
        """Get historical click rates for trend analysis"""
        cursor = self.connection.cursor(dictionary=True)

        cursor.execute('''
                       SELECT
                           DATE (sent_at) as date, COUNT (*) as total, SUM (CASE WHEN clicked_link = TRUE THEN 1 ELSE 0 END) as clicks
                       FROM simulations
                       WHERE sent_at >= DATE_SUB(NOW(), INTERVAL %s DAY)
                       GROUP BY DATE (sent_at)
                       ORDER BY date
                       ''', (days,))

        results = cursor.fetchall()
        return [
            {
                'date': row['date'].isoformat(),
                'click_rate': (row['clicks'] / row['total'] * 100) if row['total'] > 0 else 0
            }
            for row in results
        ]

    def get_simulation_results(self) -> List[Dict]:
        """Get simulation campaign results"""
        cursor = self.connection.cursor(dictionary=True)

        cursor.execute('''
                       SELECT simulation_type                                        as name,
                              COUNT(*)                                               as total,
                              SUM(CASE WHEN clicked_link = TRUE THEN 1 ELSE 0 END)   as clicked,
                              SUM(CASE WHEN reported = TRUE THEN 1 ELSE 0 END)       as reported,
                              COUNT(*) - SUM(CASE WHEN clicked_link = TRUE THEN 1 ELSE 0 END)
                                  - SUM(CASE WHEN reported = TRUE THEN 1 ELSE 0 END) as ignored
                       FROM simulations
                       GROUP BY simulation_type
                       ''')

        return cursor.fetchall()

    def get_total_simulations(self) -> int:
        """Get total number of simulations sent"""
        cursor = self.connection.cursor()
        cursor.execute('SELECT COUNT(*) FROM simulations')
        return cursor.fetchone()[0]

    # ==========================================
    # TRAINING MODULE MANAGEMENT
    # ==========================================

    def create_training_module(self, title: str, description: str, content: str,
                               difficulty: str = 'beginner', estimated_time: int = 30) -> Optional[int]:
        """Create new training module"""
        cursor = self.connection.cursor()

        try:
            cursor.execute('''
                           INSERT INTO training_modules (title, description, content, difficulty, estimated_time)
                           VALUES (%s, %s, %s, %s, %s)
                           ''', (title, description, content, difficulty, estimated_time))

            self.connection.commit()
            return cursor.lastrowid
        except Error as e:
            self.connection.rollback()
            print(f"❌ Error creating training module: {e}")
            return None

    def get_training_modules(self) -> List[Dict]:
        """Get all training modules"""
        cursor = self.connection.cursor(dictionary=True)
        cursor.execute('SELECT * FROM training_modules ORDER BY difficulty, title')
        return cursor.fetchall()

    def get_training_module(self, module_id: int) -> Optional[Dict]:
        """Get specific training module"""
        cursor = self.connection.cursor(dictionary=True)
        cursor.execute('SELECT * FROM training_modules WHERE module_id = %s', (module_id,))
        return cursor.fetchone()

    def record_training_completion(self, user_id: int, module_id: int,
                                   score: int = 0, time_taken: int = 0) -> bool:
        """Record training module completion"""
        cursor = self.connection.cursor()

        try:
            cursor.execute('''
                           INSERT INTO training_completions (user_id, module_id, score, time_taken)
                           VALUES (%s, %s, %s, %s)
                           ''', (user_id, module_id, score, time_taken))

            self.connection.commit()
            return True
        except Error as e:
            self.connection.rollback()
            print(f"❌ Error recording completion: {e}")
            return False

    def get_completed_training(self, user_id: int) -> List[Dict]:
        """Get completed training modules for user"""
        cursor = self.connection.cursor(dictionary=True)

        cursor.execute('''
                       SELECT tc.*, tm.title, tm.difficulty
                       FROM training_completions tc
                                JOIN training_modules tm ON tc.module_id = tm.module_id
                       WHERE tc.user_id = %s
                       ORDER BY tc.completed_at DESC
                       ''', (user_id,))

        return cursor.fetchall()

    # ==========================================
    # EMAIL TEMPLATE MANAGEMENT
    # ==========================================

    def create_email_template(self, name: str, subject: str, body: str,
                              category: str = 'general', difficulty: str = 'medium',
                              indicators: str = None) -> Optional[int]:
        """Create email template"""
        cursor = self.connection.cursor()

        try:
            cursor.execute('''
                           INSERT INTO email_templates (name, subject, body, category, difficulty, indicators)
                           VALUES (%s, %s, %s, %s, %s, %s)
                           ''', (name, subject, body, category, difficulty, indicators))

            self.connection.commit()
            return cursor.lastrowid
        except Error as e:
            self.connection.rollback()
            print(f"❌ Error creating template: {e}")
            return None

    def get_email_templates(self, active_only: bool = True) -> List[Dict]:
        """Get all email templates"""
        cursor = self.connection.cursor(dictionary=True)

        query = 'SELECT * FROM email_templates'
        if active_only:
            query += ' WHERE active = TRUE'
        query += ' ORDER BY category, difficulty'

        cursor.execute(query)
        return cursor.fetchall()

    def get_email_template(self, template_id: int) -> Optional[Dict]:
        """Get specific email template"""
        cursor = self.connection.cursor(dictionary=True)
        cursor.execute('SELECT * FROM email_templates WHERE template_id = %s', (template_id,))
        return cursor.fetchone()

    # ==========================================
    # AUDIT LOGGING
    # ==========================================

    def log_audit(self, user_id: int, action: str, details: str = None,
                  ip_address: str = None):
        """Log audit trail"""
        cursor = self.connection.cursor()

        try:
            cursor.execute('''
                           INSERT INTO audit_logs (user_id, action, details, ip_address)
                           VALUES (%s, %s, %s, %s)
                           ''', (user_id, action, details, ip_address))

            self.connection.commit()
        except Error as e:
            print(f"❌ Error logging audit: {e}")

    def get_audit_logs(self, user_id: int = None, limit: int = 100) -> List[Dict]:
        """Get audit logs"""
        cursor = self.connection.cursor(dictionary=True)

        if user_id:
            cursor.execute('''
                           SELECT *
                           FROM audit_logs
                           WHERE user_id = %s
                           ORDER BY timestamp DESC
                               LIMIT %s
                           ''', (user_id, limit))
        else:
            cursor.execute('''
                           SELECT al.*, u.email, u.name
                           FROM audit_logs al
                                    LEFT JOIN users u ON al.user_id = u.user_id
                           ORDER BY al.timestamp DESC
                               LIMIT %s
                           ''', (limit,))

        return cursor.fetchall()

    # ==========================================
    # UTILITY METHODS
    # ==========================================

    def execute_query(self, query: str, params: tuple = None) -> List[Dict]:
        """Execute custom query (for advanced reporting)"""
        cursor = self.connection.cursor(dictionary=True)

        try:
            if params:
                cursor.execute(query, params)
            else:
                cursor.execute(query)

            return cursor.fetchall()
        except Error as e:
            print(f"❌ Query error: {e}")
            return []

    def close(self):
        """Close database connection"""
        if self.connection and self.connection.is_connected():
            self.connection.close()
            print("✅ Database connection closed")


# ==========================================
# DATABASE INITIALIZATION SCRIPT
# ==========================================

def initialize_database():
    """Initialize database with sample data"""
    print("=" * 70)
    print("INITIALIZING PHISHING TRAINING DATABASE")
    print("=" * 70)

    db_config = {
        'host': 'localhost',
        'user': 'Phsh',
        'password': 'password',
        'database': 'phishing_training'
    }

    try:
        # First, create the database if it doesn't exist
        conn = mysql.connector.connect(
            host=db_config['host'],
            user=db_config['user'],
            password=db_config['password']
        )
        cursor = conn.cursor()
        cursor.execute(f"CREATE DATABASE IF NOT EXISTS {db_config['database']}")
        conn.commit()
        conn.close()
        print(f"✅ Database '{db_config['database']}' created/verified")

        # Connect to the database
        db = PhishingDatabase(db_config)

        # Add sample training modules
        print("\n📚 Creating sample training modules...")

        modules = [
            {
                'title': 'Introduction to Phishing',
                'description': 'Learn the basics of phishing attacks and how to recognize them',
                'content': 'Phishing is a cyber attack that uses disguised emails...',
                'difficulty': 'beginner',
                'estimated_time': 15
            },
            {
                'title': 'Advanced Email Analysis',
                'description': 'Deep dive into email headers, SPF, DKIM, and DMARC',
                'content': 'Email authentication protocols help verify sender identity...',
                'difficulty': 'advanced',
                'estimated_time': 45
            },
            {
                'title': 'Social Engineering Tactics',
                'description': 'Understand psychological manipulation techniques',
                'content': 'Social engineering exploits human psychology...',
                'difficulty': 'intermediate',
                'estimated_time': 30
            }
        ]

        for module in modules:
            db.create_training_module(**module)

        print("✅ Sample training modules created")

        # Add sample email templates
        print("\n📧 Creating sample email templates...")

        templates = [
            {
                'name': 'Urgent Account Verification',
                'subject': 'URGENT: Verify your account within 24 hours',
                'body': 'Dear user, your account will be suspended unless you verify...',
                'category': 'urgency',
                'difficulty': 'easy',
                'indicators': '{"urgency": true, "suspicious_link": true, "grammar_errors": false}'
            },
            {
                'name': 'CEO Email Request',
                'subject': 'Quick favor needed',
                'body': 'Hi, I need you to process this payment urgently...',
                'category': 'spear_phishing',
                'difficulty': 'hard',
                'indicators': '{"impersonation": true, "authority": true, "urgency": true}'
            },
            {
                'name': 'Prize Winner Notification',
                'subject': 'Congratulations! You have won $10,000',
                'body': 'You are the lucky winner of our sweepstakes...',
                'category': 'lottery_scam',
                'difficulty': 'medium',
                'indicators': '{"too_good_to_be_true": true, "suspicious_link": true}'
            }
        ]

        for template in templates:
            db.create_email_template(**template)

        print("✅ Sample email templates created")

        # Add sample users
        print("\n👥 Creating sample users...")
        from crypto_module import CryptoModule
        crypto = CryptoModule()

        sample_users = [
            {'email': 'john.doe@company.com', 'name': 'John Doe', 'department': 'IT'},
            {'email': 'jane.smith@company.com', 'name': 'Jane Smith', 'department': 'Finance'},
            {'email': 'bob.wilson@company.com', 'name': 'Bob Wilson', 'department': 'Sales'},
        ]

        for user in sample_users:
            hashed_pw = crypto.hash_password('password123')
            db.create_user(user['email'], user['name'], hashed_pw, user['department'])

        print("✅ Sample users created (password: password123)")

        print("\n" + "=" * 70)
        print("DATABASE INITIALIZATION COMPLETED SUCCESSFULLY")
        print("=" * 70)
        print("\n📝 Summary:")
        print(f"  • Admin user: admin@company.com / admin123")
        print(f"  • Sample users: 3 users created")
        print(f"  • Training modules: {len(modules)} modules")
        print(f"  • Email templates: {len(templates)} templates")
        print("\n✅ Database is ready for use!")

        db.close()

    except Error as e:
        print(f"❌ Initialization failed: {e}")


if __name__ == "__main__":
    initialize_database()