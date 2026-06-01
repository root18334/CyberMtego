"""
Add Test Users to Database
Run this script to add mock users for testing
"""

from database_module import PhishingDatabase
from crypto_module import CryptoModule
from config import get_config


def add_test_users():
    """Add test users to the database"""
    print("=" * 70)
    print("ADDING TEST USERS TO DATABASE")
    print("=" * 70)
    print()

    # Initialize modules
    config = get_config()
    db = PhishingDatabase(config.get_db_config())
    crypto = CryptoModule()

    # Test users to add
    test_users = [
        {
            'email': 'admin@company.com',
            'name': 'Administrator',
            'password': 'admin123',
            'department': 'IT',
            'role': 'admin'
        },
        {
            'email': 'john.doe@company.com',
            'name': 'John Doe',
            'password': 'password123',
            'department': 'IT',
            'role': 'user'
        },
        {
            'email': 'jane.smith@company.com',
            'name': 'Jane Smith',
            'password': 'password123',
            'department': 'Finance',
            'role': 'user'
        },
        {
            'email': 'bob.wilson@company.com',
            'name': 'Bob Wilson',
            'password': 'password123',
            'department': 'Sales',
            'role': 'user'
        },
        {
            'email': 'alice.johnson@company.com',
            'name': 'Alice Johnson',
            'password': 'password123',
            'department': 'HR',
            'role': 'user'
        }
    ]

    print("📝 Creating test users...\n")

    created_count = 0
    existing_count = 0

    for user_data in test_users:
        # Check if user already exists
        cursor = db.connection.cursor(dictionary=True)
        cursor.execute('SELECT user_id FROM users WHERE email = %s', (user_data['email'],))
        existing_user = cursor.fetchone()

        if existing_user:
            print(f"⚠️  User already exists: {user_data['email']} ({user_data['role']})")
            existing_count += 1
        else:
            # Hash password
            hashed_password = crypto.hash_password(user_data['password'])

            # Create user
            user_id = db.create_user(
                email=user_data['email'],
                name=user_data['name'],
                password_hash=hashed_password,
                department=user_data['department'],
                role=user_data['role']
            )

            if user_id:
                print(f"✅ Created user: {user_data['email']} ({user_data['role']})")
                print(f"   Name: {user_data['name']}")
                print(f"   Department: {user_data['department']}")
                print(f"   Password: {user_data['password']}")
                print()
                created_count += 1
            else:
                print(f"❌ Failed to create user: {user_data['email']}")
                print()

    print("=" * 70)
    print(f"SUMMARY: Created {created_count} new users, {existing_count} already existed")
    print("=" * 70)
    print()

    # Display login credentials
    print("🔐 LOGIN CREDENTIALS FOR TESTING:")
    print("-" * 70)
    print()
    print("👨‍💼 ADMIN ACCOUNT:")
    print("   Email: admin@company.com")
    print("   Password: admin123")
    print("   → Redirects to: /admin/dashboard")
    print()
    print("👤 USER ACCOUNTS:")
    print("   Email: john.doe@company.com")
    print("   Password: password123")
    print("   → Redirects to: /dashboard")
    print()
    print("   Email: jane.smith@company.com")
    print("   Password: password123")
    print("   → Redirects to: /dashboard")
    print()
    print("=" * 70)
    print()
    print("✅ You can now login at: http://localhost:5000/login")
    print()

    db.close()


if __name__ == "__main__":
    try:
        add_test_users()
    except Exception as e:
        print(f"❌ Error: {e}")
        import traceback

        traceback.print_exc()