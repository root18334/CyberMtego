"""
Cryptography Module for Phishing Simulation and Awareness Tool
Handles encryption, signature verification, secure token generation,
and email security verification for the training platform.
"""

import hashlib
import hmac
import secrets
import base64
from datetime import datetime, timedelta, timezone
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.backends import default_backend
from cryptography.x509 import load_pem_x509_certificate
import json
import os


class CryptoModule:
    """Handles cryptographic operations for phishing simulation platform"""

    def __init__(self, master_key=None):
        """
        Initialize crypto module with optional master key
        If no key provided, generates a new one
        """
        if master_key:
            self.master_key = master_key
        else:
            self.master_key = Fernet.generate_key()

        self.cipher = Fernet(self.master_key)
        self.backend = default_backend()

    # ==========================================
    # SECURE TOKEN GENERATION FOR SIMULATIONS
    # ==========================================

    def generate_tracking_token(self, user_id, simulation_id, expiry_hours=24):
        """
        Generate secure tracking token for phishing simulation links
        Used to track when users click on simulated phishing links
        """
        token_data = {
            'user_id': user_id,
            'simulation_id': simulation_id,
            'timestamp': datetime.now(timezone.utc).isoformat(),
            'expires': (datetime.now(timezone.utc) + timedelta(hours=expiry_hours)).isoformat(),
            'nonce': secrets.token_hex(16)
        }

        # Encrypt the token data
        json_data = json.dumps(token_data).encode()
        encrypted_token = self.cipher.encrypt(json_data)

        # Return URL-safe token
        return base64.urlsafe_b64encode(encrypted_token).decode()

    def verify_tracking_token(self, token):
        """
        Verify and decode tracking token
        Returns token data if valid, None if invalid or expired
        """
        try:
            # Decode and decrypt
            encrypted_data = base64.urlsafe_b64decode(token.encode())
            decrypted_data = self.cipher.decrypt(encrypted_data)
            token_data = json.loads(decrypted_data.decode())

            # Check expiry
            expiry_time = datetime.fromisoformat(token_data['expires'])
            if datetime.now(timezone.utc) > expiry_time:
                return None, "Token expired"

            return token_data, "Valid"

        except Exception as e:
            return None, f"Invalid token: {str(e)}"

    # ==========================================
    # EMAIL SIGNATURE VERIFICATION
    # ==========================================

    def verify_email_signature(self, email_content, signature, public_key_pem):
        """
        Verify email signature (DKIM-like verification)
        Used to teach users about email authentication
        """
        try:
            # Load public key
            public_key = serialization.load_pem_public_key(
                public_key_pem.encode(),
                backend=self.backend
            )

            # Verify signature
            public_key.verify(
                base64.b64decode(signature),
                email_content.encode(),
                padding.PSS(
                    mgf=padding.MGF1(hashes.SHA256()),
                    salt_length=padding.PSS.MAX_LENGTH
                ),
                hashes.SHA256()
            )
            return True, "Signature valid - Email authenticated"

        except Exception as e:
            return False, f"Invalid signature: {str(e)}"

    def sign_email_content(self, email_content, private_key_pem):
        """
        Sign email content (for creating legitimate training examples)
        """
        try:
            private_key = serialization.load_pem_private_key(
                private_key_pem.encode(),
                password=None,
                backend=self.backend
            )

            signature = private_key.sign(
                email_content.encode(),
                padding.PSS(
                    mgf=padding.MGF1(hashes.SHA256()),
                    salt_length=padding.PSS.MAX_LENGTH
                ),
                hashes.SHA256()
            )

            return base64.b64encode(signature).decode()

        except Exception as e:
            return None

    # ==========================================
    # USER DATA ENCRYPTION (COMPLIANCE)
    # ==========================================

    def encrypt_user_data(self, data):
        """
        Encrypt sensitive user data (emails, responses, PII)
        Ensures compliance with data protection regulations
        """
        if isinstance(data, str):
            data = data.encode()
        elif isinstance(data, dict):
            data = json.dumps(data).encode()

        encrypted = self.cipher.encrypt(data)
        return base64.b64encode(encrypted).decode()

    def decrypt_user_data(self, encrypted_data):
        """Decrypt user data"""
        try:
            decoded = base64.b64decode(encrypted_data.encode())
            decrypted = self.cipher.decrypt(decoded)

            # Try to parse as JSON
            try:
                return json.loads(decrypted.decode())
            except:
                return decrypted.decode()

        except Exception as e:
            return None

    # ==========================================
    # FILE INTEGRITY VERIFICATION
    # ==========================================

    def hash_file(self, file_path, algorithm='sha256'):
        """
        Generate hash of file for integrity verification
        Used to verify email attachments in simulations
        """
        hash_algo = getattr(hashlib, algorithm)()

        try:
            with open(file_path, 'rb') as f:
                for chunk in iter(lambda: f.read(4096), b""):
                    hash_algo.update(chunk)

            return hash_algo.hexdigest()

        except Exception as e:
            return None

    def verify_file_hash(self, file_path, expected_hash, algorithm='sha256'):
        """Verify file integrity against expected hash"""
        actual_hash = self.hash_file(file_path, algorithm)

        if actual_hash is None:
            return False, "Could not read file"

        if actual_hash == expected_hash:
            return True, "File integrity verified"
        else:
            return False, "File hash mismatch - potential tampering"

    # ==========================================
    # SECURE SESSION MANAGEMENT
    # ==========================================

    def generate_session_token(self, user_id):
        """Generate secure session token for web interface"""
        session_data = {
            'user_id': user_id,
            'created': datetime.now(timezone.utc).isoformat(),
            'session_id': secrets.token_urlsafe(32)
        }

        # Create HMAC signature
        message = json.dumps(session_data).encode()
        signature = hmac.new(
            self.master_key,
            message,
            hashlib.sha256
        ).hexdigest()

        session_data['signature'] = signature

        return base64.urlsafe_b64encode(
            json.dumps(session_data).encode()
        ).decode()

    def verify_session_token(self, token):
        """Verify session token authenticity"""
        try:
            decoded = base64.urlsafe_b64decode(token.encode())
            session_data = json.loads(decoded.decode())

            # Extract and verify signature
            signature = session_data.pop('signature')
            message = json.dumps(session_data).encode()

            expected_signature = hmac.new(
                self.master_key,
                message,
                hashlib.sha256
            ).hexdigest()

            if hmac.compare_digest(signature, expected_signature):
                return session_data, "Valid session"
            else:
                return None, "Invalid signature"

        except Exception as e:
            return None, f"Invalid token: {str(e)}"

    # ==========================================
    # PASSWORD SECURITY (FOR USER ACCOUNTS)
    # ==========================================

    def hash_password(self, password, salt=None):
        """
        Hash password using PBKDF2
        Used for storing user credentials securely
        """
        if salt is None:
            salt = os.urandom(16)

        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt,
            iterations=100000,
            backend=self.backend
        )

        key = kdf.derive(password.encode())

        # Return salt + hash for storage
        return base64.b64encode(salt + key).decode()

    def verify_password(self, password, stored_hash):
        """Verify password against stored hash"""
        try:
            decoded = base64.b64decode(stored_hash.encode())
            salt = decoded[:16]
            stored_key = decoded[16:]

            kdf = PBKDF2HMAC(
                algorithm=hashes.SHA256(),
                length=32,
                salt=salt,
                iterations=100000,
                backend=self.backend
            )

            key = kdf.derive(password.encode())

            return hmac.compare_digest(key, stored_key)

        except Exception:
            return False

    # ==========================================
    # SECURE LOG ENCRYPTION
    # ==========================================

    def encrypt_log_entry(self, log_data):
        """
        Encrypt log entries for secure audit trail
        Ensures logs cannot be tampered with
        """
        if isinstance(log_data, dict):
            log_data['timestamp'] = datetime.now(timezone.utc).isoformat()
            log_json = json.dumps(log_data).encode()
        else:
            log_json = str(log_data).encode()

        encrypted = self.cipher.encrypt(log_json)

        # Add integrity check
        integrity_hash = hashlib.sha256(encrypted).hexdigest()

        return {
            'encrypted_log': base64.b64encode(encrypted).decode(),
            'integrity_hash': integrity_hash
        }

    def decrypt_log_entry(self, encrypted_log_data):
        """Decrypt and verify log entry integrity"""
        try:
            encrypted = base64.b64decode(
                encrypted_log_data['encrypted_log'].encode()
            )

            # Verify integrity
            computed_hash = hashlib.sha256(encrypted).hexdigest()
            if computed_hash != encrypted_log_data['integrity_hash']:
                return None, "Log integrity check failed - possible tampering"

            decrypted = self.cipher.decrypt(encrypted)

            try:
                return json.loads(decrypted.decode()), "Valid"
            except:
                return decrypted.decode(), "Valid"

        except Exception as e:
            return None, f"Decryption failed: {str(e)}"

    # ==========================================
    # KEY MANAGEMENT UTILITIES
    # ==========================================

    def generate_rsa_keypair(self, key_size=2048):
        """Generate RSA keypair for email signing/verification demos"""
        private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=key_size,
            backend=self.backend
        )

        public_key = private_key.public_key()

        # Serialize keys
        private_pem = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption()
        ).decode()

        public_pem = public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        ).decode()

        return {
            'private_key': private_pem,
            'public_key': public_pem
        }

    def save_master_key(self, filepath):
        """Save master key to file (for production use)"""
        try:
            with open(filepath, 'wb') as f:
                f.write(self.master_key)
            return True
        except Exception as e:
            return False

    @staticmethod
    def load_master_key(filepath):
        """Load master key from file"""
        try:
            with open(filepath, 'rb') as f:
                return f.read()
        except Exception as e:
            return None


# ==========================================
# DEMONSTRATION AND TESTING
# ==========================================

def demo_crypto_module():
    """Demonstrate crypto module capabilities"""
    print("=" * 60)
    print("PHISHING SIMULATION CRYPTOGRAPHY MODULE DEMO")
    print("=" * 60)

    crypto = CryptoModule()

    # 1. Tracking Token Generation
    print("\n[1] Generating Tracking Token for Simulation...")
    token = crypto.generate_tracking_token(
        user_id=101,
        simulation_id=5001,
        expiry_hours=24
    )
    print(f"✅ Token Generated: {token[:50]}...")

    # Verify token
    data, status = crypto.verify_tracking_token(token)
    print(f"✅ Token Verification: {status}")
    print(f"   User ID: {data['user_id']}, Simulation ID: {data['simulation_id']}")

    # 2. User Data Encryption
    print("\n[2] Encrypting User Response Data...")
    user_response = {
        'user_id': 101,
        'clicked_link': True,
        'time_taken': 45,
        'email': 'user@example.com'
    }
    encrypted = crypto.encrypt_user_data(user_response)
    print(f"✅ Encrypted: {encrypted[:50]}...")

    decrypted = crypto.decrypt_user_data(encrypted)
    print(f"✅ Decrypted: {decrypted}")

    # 3. Password Hashing
    print("\n[3] Secure Password Hashing...")
    password = "SecurePassword123!"
    hashed = crypto.hash_password(password)
    print(f"✅ Password Hashed: {hashed[:50]}...")

    is_valid = crypto.verify_password(password, hashed)
    print(f"✅ Password Verification: {'Valid' if is_valid else 'Invalid'}")

    # 4. Session Token
    print("\n[4] Generating Session Token...")
    session_token = crypto.generate_session_token(user_id=101)
    print(f"✅ Session Token: {session_token[:50]}...")

    session_data, status = crypto.verify_session_token(session_token)
    print(f"✅ Session Verification: {status}")

    # 5. Log Encryption
    print("\n[5] Encrypting Audit Log...")
    log_entry = {
        'event': 'phishing_link_clicked',
        'user_id': 101,
        'simulation_id': 5001,
        'ip_address': '192.168.1.100'
    }
    encrypted_log = crypto.encrypt_log_entry(log_entry)
    print(f"✅ Log Encrypted with Integrity Hash")

    decrypted_log, status = crypto.decrypt_log_entry(encrypted_log)
    print(f"✅ Log Decryption: {status}")
    print(f"   Event: {decrypted_log['event']}")

    # 6. RSA Keypair Generation (for email signing demos)
    print("\n[6] Generating RSA Keypair for Email Signing...")
    keypair = crypto.generate_rsa_keypair()
    print(f"✅ Private Key: {keypair['private_key'][:50]}...")
    print(f"✅ Public Key: {keypair['public_key'][:50]}...")

    # 7. Email Signing and Verification
    print("\n[7] Email Signature Verification Demo...")
    email_content = "This is a legitimate training email from your security team."
    signature = crypto.sign_email_content(email_content, keypair['private_key'])
    print(f"✅ Email Signed: {signature[:50]}...")

    is_valid, message = crypto.verify_email_signature(
        email_content,
        signature,
        keypair['public_key']
    )
    print(f"✅ Signature Verification: {message}")

    print("\n" + "=" * 60)
    print("DEMO COMPLETED SUCCESSFULLY")
    print("=" * 60)


if __name__ == "__main__":
    demo_crypto_module()