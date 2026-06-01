"""
Configuration Module - Centralized and Secure Configuration Management
Loads settings from environment variables for production security
"""

import os
from dotenv import load_dotenv
from pathlib import Path

# Load environment variables from .env file
load_dotenv()


class Config:
    """Base configuration"""

    # Flask Settings
    SECRET_KEY = os.getenv('SECRET_KEY', os.urandom(32).hex())
    DEBUG = os.getenv('DEBUG', 'False').lower() == 'true'
    HOST = os.getenv('HOST', '0.0.0.0')
    PORT = int(os.getenv('PORT', 5000))

    # Base URL for tracking links
    BASE_URL = os.getenv('BASE_URL', 'http://localhost:5000')

    # Database Configuration
    DB_HOST = os.getenv('DB_HOST', 'localhost')
    DB_PORT = int(os.getenv('DB_PORT', 3306))
    DB_USER = os.getenv('DB_USER', 'Phsh')
    DB_PASSWORD = os.getenv('DB_PASSWORD', 'password')
    DB_NAME = os.getenv('DB_NAME', 'phishing_training')

    @classmethod
    def get_db_config(cls) -> dict:
        """Get database configuration dictionary"""
        return {
            'host': cls.DB_HOST,
            'port': cls.DB_PORT,
            'user': cls.DB_USER,
            'password': cls.DB_PASSWORD,
            'database': cls.DB_NAME
        }

    # SMTP Configuration (for sending simulation emails)
    SMTP_SERVER = os.getenv('SMTP_SERVER', 'smtp.gmail.com')
    SMTP_PORT = int(os.getenv('SMTP_PORT', 587))
    SMTP_USERNAME = os.getenv('SMTP_USERNAME', 'your-email@gmail.com')
    SMTP_PASSWORD = os.getenv('SMTP_PASSWORD', 'your-app-password')
    SMTP_FROM_EMAIL = os.getenv('SMTP_FROM_EMAIL', 'security-training@company.com')
    SMTP_FROM_NAME = os.getenv('SMTP_FROM_NAME', 'Security Training Team')
    SMTP_USE_TLS = os.getenv('SMTP_USE_TLS', 'True').lower() == 'true'

    @classmethod
    def get_smtp_config(cls) -> dict:
        """Get SMTP configuration dictionary"""
        return {
            'server': cls.SMTP_SERVER,
            'port': cls.SMTP_PORT,
            'username': cls.SMTP_USERNAME,
            'password': cls.SMTP_PASSWORD,
            'from_email': cls.SMTP_FROM_EMAIL,
            'from_name': cls.SMTP_FROM_NAME,
            'use_tls': cls.SMTP_USE_TLS
        }

    # IMAP Configuration (for email protocol education)
    IMAP_SERVER = os.getenv('IMAP_SERVER', 'imap.gmail.com')
    IMAP_PORT = int(os.getenv('IMAP_PORT', 993))
    IMAP_USERNAME = os.getenv('IMAP_USERNAME', '')
    IMAP_PASSWORD = os.getenv('IMAP_PASSWORD', '')

    @classmethod
    def get_imap_config(cls) -> dict:
        """Get IMAP configuration dictionary"""
        return {
            'server': cls.IMAP_SERVER,
            'port': cls.IMAP_PORT,
            'username': cls.IMAP_USERNAME,
            'password': cls.IMAP_PASSWORD
        }

    # VirusTotal API
    VIRUSTOTAL_API_KEY = os.getenv('VIRUSTOTAL_API_KEY', '')

    # Cryptography Settings
    CRYPTO_MASTER_KEY_PATH = os.getenv('CRYPTO_MASTER_KEY_PATH', 'keys/master.key')
    TOKEN_EXPIRY_HOURS = int(os.getenv('TOKEN_EXPIRY_HOURS', 72))

    # Security Settings
    SESSION_COOKIE_SECURE = os.getenv('SESSION_COOKIE_SECURE', 'False').lower() == 'true'
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = 'Lax'
    PERMANENT_SESSION_LIFETIME = int(os.getenv('SESSION_LIFETIME', 3600))  # 1 hour

    # Rate Limiting
    RATELIMIT_ENABLED = os.getenv('RATELIMIT_ENABLED', 'True').lower() == 'true'
    RATELIMIT_DEFAULT = os.getenv('RATELIMIT_DEFAULT', '100 per hour')

    # File Upload Settings
    MAX_CONTENT_LENGTH = int(os.getenv('MAX_CONTENT_LENGTH', 16 * 1024 * 1024))  # 16MB
    UPLOAD_FOLDER = os.getenv('UPLOAD_FOLDER', 'uploads')
    ALLOWED_EXTENSIONS = {'txt', 'pdf', 'png', 'jpg', 'jpeg', 'gif', 'eml', 'msg'}

    # Reporting
    REPORT_OUTPUT_DIR = os.getenv('REPORT_OUTPUT_DIR', 'reports')

    # Logging
    LOG_LEVEL = os.getenv('LOG_LEVEL', 'INFO')
    LOG_FILE = os.getenv('LOG_FILE', 'logs/phishing_platform.log')

    # Email Simulation Settings
    MAX_SIMULATIONS_PER_USER_PER_DAY = int(os.getenv('MAX_SIMS_PER_USER_DAY', 5))
    SIMULATION_COOLDOWN_HOURS = int(os.getenv('SIM_COOLDOWN_HOURS', 24))

    # Training Module Settings
    TRAINING_QUIZ_PASS_SCORE = int(os.getenv('QUIZ_PASS_SCORE', 80))
    TRAINING_CERTIFICATE_ENABLED = os.getenv('CERT_ENABLED', 'True').lower() == 'true'


class DevelopmentConfig(Config):
    """Development configuration"""
    DEBUG = True
    TESTING = False


class ProductionConfig(Config):
    """Production configuration"""
    DEBUG = False
    TESTING = False
    SESSION_COOKIE_SECURE = True

    # Enforce environment variables in production
    @classmethod
    def validate(cls):
        """Validate that required environment variables are set"""
        required_vars = [
            'SECRET_KEY',
            'DB_PASSWORD',
            'SMTP_PASSWORD'
        ]

        missing = []
        for var in required_vars:
            if not os.getenv(var):
                missing.append(var)

        if missing:
            raise ValueError(f"Missing required environment variables: {', '.join(missing)}")


class TestingConfig(Config):
    """Testing configuration"""
    TESTING = True
    DEBUG = True
    DB_NAME = 'phishing_training_test'


# Configuration dictionary
config = {
    'development': DevelopmentConfig,
    'production': ProductionConfig,
    'testing': TestingConfig,
    'default': DevelopmentConfig
}


def get_config(env: str = None) -> Config:
    """
    Get configuration object based on environment

    Args:
        env: Environment name ('development', 'production', 'testing')
             If None, reads from FLASK_ENV environment variable

    Returns:
        Configuration object
    """
    if env is None:
        env = os.getenv('FLASK_ENV', 'development')

    config_obj = config.get(env, config['default'])

    # Validate production configuration
    if env == 'production':
        config_obj.validate()

    return config_obj


def create_directories():
    """Create necessary directories if they don't exist"""
    directories = [
        Config.UPLOAD_FOLDER,
        Config.REPORT_OUTPUT_DIR,
        'logs',
        'keys',
        'templates',
        'static/css',
        'static/js',
        'static/img'
    ]

    for directory in directories:
        Path(directory).mkdir(parents=True, exist_ok=True)

    print("✅ Created necessary directories")


def generate_env_template():
    """Generate .env.template file for deployment"""
    template = """# Flask Configuration
SECRET_KEY=your-secret-key-here-generate-with-secrets-token-hex
DEBUG=False
FLASK_ENV=production
HOST=0.0.0.0
PORT=5000
BASE_URL=https://your-domain.com

# Database Configuration
DB_HOST=localhost
DB_PORT=3306
DB_USER=phishing_user
DB_PASSWORD=your-secure-database-password
DB_NAME=phishing_training

# SMTP Configuration (for sending simulation emails)
SMTP_SERVER=smtp.gmail.com
SMTP_PORT=587
SMTP_USERNAME=your-email@gmail.com
SMTP_PASSWORD=your-app-specific-password
SMTP_FROM_EMAIL=security-training@company.com
SMTP_FROM_NAME=Security Training Team
SMTP_USE_TLS=True

# IMAP Configuration (optional - for email protocol education)
IMAP_SERVER=imap.gmail.com
IMAP_PORT=993
IMAP_USERNAME=your-email@gmail.com
IMAP_PASSWORD=your-app-specific-password

# VirusTotal API (optional - for URL analysis)
VIRUSTOTAL_API_KEY=your-virustotal-api-key

# Security Settings
SESSION_COOKIE_SECURE=True
SESSION_LIFETIME=3600
TOKEN_EXPIRY_HOURS=72

# Rate Limiting
RATELIMIT_ENABLED=True
RATELIMIT_DEFAULT=100 per hour

# File Upload
MAX_CONTENT_LENGTH=16777216
UPLOAD_FOLDER=uploads
REPORT_OUTPUT_DIR=reports

# Logging
LOG_LEVEL=INFO
LOG_FILE=logs/phishing_platform.log

# Email Simulation
MAX_SIMS_PER_USER_DAY=5
SIM_COOLDOWN_HOURS=24

# Training
QUIZ_PASS_SCORE=80
CERT_ENABLED=True
"""

    with open('.env.template', 'w') as f:
        f.write(template)

    print("✅ Generated .env.template file")
    print("📝 Copy to .env and fill in your values")


if __name__ == "__main__":
    print("=" * 70)
    print("CONFIGURATION MODULE - SETUP")
    print("=" * 70)

    # Create directories
    create_directories()

    # Generate template
    generate_env_template()

    # Test configuration loading
    print("\n📋 Current Configuration:")
    cfg = get_config()
    print(f"   Environment: {os.getenv('FLASK_ENV', 'development')}")
    print(f"   Debug Mode: {cfg.DEBUG}")
    print(f"   Database: {cfg.DB_HOST}:{cfg.DB_PORT}/{cfg.DB_NAME}")
    print(f"   SMTP Server: {cfg.SMTP_SERVER}:{cfg.SMTP_PORT}")
    print(f"   Base URL: {cfg.BASE_URL}")

    print("\n" + "=" * 70)
    print("SETUP COMPLETED")
    print("=" * 70)
    print("\n⚠️  IMPORTANT:")
    print("   1. Copy .env.template to .env")
    print("   2. Fill in all configuration values")
    print("   3. Never commit .env file to version control")
    print("   4. Generate a strong SECRET_KEY for production")
    print("   5. Use app-specific passwords for Gmail")