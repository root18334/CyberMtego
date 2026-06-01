#!/bin/bash
# MariaDB Setup Script for Phishing Training Platform
# Run this script to create the database user and grant permissions

echo "=========================================="
echo "MariaDB Setup for Phishing Training"
echo "=========================================="
echo ""

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

# Check if MariaDB is running
if ! systemctl is-active --quiet mariadb; then
    echo -e "${RED}❌ MariaDB is not running. Starting it...${NC}"
    sudo systemctl start mariadb
    sleep 2
fi

echo -e "${GREEN}✅ MariaDB is running${NC}"
echo ""

# Database configuration
DB_NAME="phishing_training"
DB_USER="Phsh"
DB_PASS="password"

echo "Database Configuration:"
echo "  Database: $DB_NAME"
echo "  User: $DB_USER"
echo "  Password: $DB_PASS"
echo ""
echo -e "${YELLOW}⚠️  You should change the password in production!${NC}"
echo ""

# Create SQL commands
SQL_COMMANDS=$(cat <<EOF
-- Create database
CREATE DATABASE IF NOT EXISTS $DB_NAME CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;

-- Create user (drop if exists first)
DROP USER IF EXISTS '$DB_USER'@'localhost';
CREATE USER '$DB_USER'@'localhost' IDENTIFIED BY '$DB_PASS';

-- Grant all privileges on the database
GRANT ALL PRIVILEGES ON $DB_NAME.* TO '$DB_USER'@'localhost';

-- Grant CREATE privilege for creating the database
GRANT CREATE ON *.* TO '$DB_USER'@'localhost';

-- Flush privileges
FLUSH PRIVILEGES;

-- Show user
SELECT User, Host FROM mysql.user WHERE User = '$DB_USER';
EOF
)

echo "Executing SQL commands..."
echo ""

# Execute SQL commands as root
sudo mysql -u root <<EOF
$SQL_COMMANDS
EOF

if [ $? -eq 0 ]; then
    echo ""
    echo -e "${GREEN}=========================================="
    echo "✅ Database Setup Completed Successfully!"
    echo "==========================================${NC}"
    echo ""
    echo "Database Details:"
    echo "  Host: localhost"
    echo "  Port: 3306"
    echo "  Database: $DB_NAME"
    echo "  Username: $DB_USER"
    echo "  Password: $DB_PASS"
    echo ""
    echo "Test connection with:"
    echo "  mysql -u $DB_USER -p$DB_PASS $DB_NAME"
    echo ""
else
    echo ""
    echo -e "${RED}=========================================="
    echo "❌ Database Setup Failed!"
    echo "==========================================${NC}"
    echo ""
    echo "Try running manually:"
    echo "  sudo mysql -u root"
    echo "Then paste the SQL commands above."
    exit 1
fi

# Test the connection
echo "Testing connection..."
mysql -u $DB_USER -p$DB_PASS $DB_NAME -e "SELECT 'Connection successful!' AS Status;" 2>/dev/null

if [ $? -eq 0 ]; then
    echo -e "${GREEN}✅ Connection test passed!${NC}"
    echo ""
    echo "You can now run:"
    echo "  python database_module.py"
else
    echo -e "${RED}❌ Connection test failed. Check credentials.${NC}"
    exit 1
fi