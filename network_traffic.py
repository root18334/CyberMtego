import psycopg2
from psycopg2 import sql
from typing import Dict


class PhishingDatabase:
    """Manages user interaction tracking and analytics with PostgreSQL"""

    def __init__(self, db_config=None):

        if db_config is None:
            # Default configuration - UPDATE THESE VALUES
            db_config = {
                'host': 'localhost',
                'port': 5432,
                'database': 'phishing_training',
                'user': 'postgres',
                'password': 'password'
            }

        try:
            self.conn = psycopg2.connect(**db_config)
            self.conn.autocommit = False  # Use manual commits for better control
            print("✅ Successfully connected to PostgreSQL database")
            self.create_tables()
        except psycopg2.Error as e:
            print(f"❌ Error connecting to PostgreSQL database: {e}")
            raise

    def create_tables(self):
        """Create necessary tables if they don't exist"""
        cursor = self.conn.cursor()

        try:
            # User tracking table
            cursor.execute('''
                           CREATE TABLE IF NOT EXISTS users
                           (
                               user_id
                               SERIAL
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
                           ),
                               created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                               )
                           ''')

            # Simulation attempts table
            cursor.execute('''
                           CREATE TABLE IF NOT EXISTS simulations
                           (
                               sim_id
                               SERIAL
                               PRIMARY
                               KEY,
                               user_id
                               INTEGER,
                               simulation_type
                               VARCHAR
                           (
                               100
                           ),
                               sent_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                               opened BOOLEAN DEFAULT FALSE,
                               clicked_link BOOLEAN DEFAULT FALSE,
                               reported BOOLEAN DEFAULT FALSE,
                               response_time INTEGER,
                               FOREIGN KEY
                           (
                               user_id
                           ) REFERENCES users
                           (
                               user_id
                           )
                               )
                           ''')

            # User responses and feedback
            cursor.execute('''
                           CREATE TABLE IF NOT EXISTS responses
                           (
                               response_id
                               SERIAL
                               PRIMARY
                               KEY,
                               sim_id
                               INTEGER,
                               action_type
                               VARCHAR
                           (
                               50
                           ),
                               action_time TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                               details TEXT,
                               FOREIGN KEY
                           (
                               sim_id
                           ) REFERENCES simulations
                           (
                               sim_id
                           )
                               )
                           ''')

            self.conn.commit()
            print("✅ Database tables created successfully")

        except psycopg2.Error as e:
            self.conn.rollback()
            print(f"❌ Error creating tables: {e}")
            raise

    def add_user(self, email: str, name: str) -> int:
        """Add a new user or return existing user ID"""
        cursor = self.conn.cursor()
        try:
            cursor.execute(
                'INSERT INTO users (email, name) VALUES (%s, %s) RETURNING user_id',
                (email, name)
            )
            user_id = cursor.fetchone()[0]
            self.conn.commit()
            return user_id
        except psycopg2.IntegrityError:
            self.conn.rollback()
            cursor.execute('SELECT user_id FROM users WHERE email = %s', (email,))
            return cursor.fetchone()[0]
        except psycopg2.Error as e:
            self.conn.rollback()
            print(f"❌ Error adding user: {e}")
            raise

    def log_simulation(self, user_id: int, sim_type: str) -> int:
        """Log a new simulation"""
        cursor = self.conn.cursor()
        try:
            cursor.execute('''
                           INSERT INTO simulations (user_id, simulation_type)
                           VALUES (%s, %s) RETURNING sim_id
                           ''', (user_id, sim_type))
            sim_id = cursor.fetchone()[0]
            self.conn.commit()
            return sim_id
        except psycopg2.Error as e:
            self.conn.rollback()
            print(f"❌ Error logging simulation: {e}")
            raise

    def log_response(self, sim_id: int, action_type: str, details: str = None):
        """Log user response to simulation"""
        cursor = self.conn.cursor()
        try:
            cursor.execute('''
                           INSERT INTO responses (sim_id, action_type, details)
                           VALUES (%s, %s, %s)
                           ''', (sim_id, action_type, details))

            # Update simulation record
            if action_type == 'opened':
                cursor.execute('UPDATE simulations SET opened = TRUE WHERE sim_id = %s', (sim_id,))
            elif action_type == 'clicked':
                cursor.execute('UPDATE simulations SET clicked_link = TRUE WHERE sim_id = %s', (sim_id,))
            elif action_type == 'reported':
                cursor.execute('UPDATE simulations SET reported = TRUE WHERE sim_id = %s', (sim_id,))

            self.conn.commit()
        except psycopg2.Error as e:
            self.conn.rollback()
            print(f"❌ Error logging response: {e}")
            raise

    def get_user_stats(self, user_id: int) -> Dict:
        """Get statistics for a specific user"""
        cursor = self.conn.cursor()
        try:
            cursor.execute('''
                           SELECT COUNT(*)                                             as total_sims,
                                  SUM(CASE WHEN clicked_link = TRUE THEN 1 ELSE 0 END) as clicked,
                                  SUM(CASE WHEN reported = TRUE THEN 1 ELSE 0 END)     as reported
                           FROM simulations
                           WHERE user_id = %s
                           ''', (user_id,))

            row = cursor.fetchone()
            return {
                'total_simulations': row[0],
                'clicked_count': row[1] or 0,
                'reported_count': row[2] or 0,
                'success_rate': (row[2] / row[0] * 100) if row[0] > 0 else 0
            }
        except psycopg2.Error as e:
            print(f"❌ Error getting user stats: {e}")
            raise

    def close(self):
        """Close database connection"""
        if self.conn:
            self.conn.close()
            print("✅ Database connection closed")


# Example configuration
if __name__ == '__main__':
    # Test connection
    db_config = {
        'host': 'localhost',
        'port': 5432,
        'database': 'phishing_training',
        'user': 'postgres',
        'password': 'password'
    }

    try:
        db = PhishingDatabase(db_config)
        print("Connection test successful!")

        # Add test data
        print("\n📝 Adding test users...")
        user_id1 = db.add_user('john.doe@company.com', 'John Doe')
        user_id2 = db.add_user('jane.smith@company.com', 'Jane Smith')
        print(f"✅ Added users with IDs: {user_id1}, {user_id2}")

        # Add test simulations
        print("\n📧 Creating test simulations...")
        sim_id1 = db.log_simulation(user_id1, 'urgent_verification')
        sim_id2 = db.log_simulation(user_id2, 'prize_winner')
        print(f"✅ Created simulations with IDs: {sim_id1}, {sim_id2}")

        # Log some responses
        print("\n📊 Logging user responses...")
        db.log_response(sim_id1, 'clicked', 'User clicked phishing link')
        db.log_response(sim_id2, 'reported', 'User reported suspicious email')
        print("✅ Responses logged")

        # Get stats
        print("\n📈 User Statistics:")
        stats1 = db.get_user_stats(user_id1)
        stats2 = db.get_user_stats(user_id2)
        print(f"John Doe: {stats1}")
        print(f"Jane Smith: {stats2}")

        db.close()
    except Exception as e:
        print(f"Connection test failed: {e}")