
import hashlib
import secrets
import json
import os


class LoginVerification:
    """A class to handle login verification using hash comparison."""

    def __init__(self, users_file='users.json'):
        self.users_file = users_file
        self.users = self._load_users()

    def _load_users(self):
        """Load users from file if it exists."""
        if os.path.exists(self.users_file):
            try:
                with open(self.users_file, 'r') as f:
                    return json.load(f)
            except (json.JSONDecodeError, IOError):
                return {}
        return {}

    def _save_users(self):
        """Save users to file."""
        with open(self.users_file, 'w') as f:
            json.dump(self.users, f, indent=4)

    def _generate_uid(self):
        """Generate a unique user ID."""
        # Find the maximum uid currently in use
        max_uid = 0
        for user_data in self.users.values():
            if 'uid' in user_data and user_data['uid'] > max_uid:
                max_uid = user_data['uid']
        return max_uid + 1

    def _generate_salt(self):
        """Generate a random salt for hashing."""
        return secrets.token_hex(32)

    def _hash_password(self, password, salt):
        """Hash a password with a salt using SHA-256."""
        # Combine password and salt, then hash
        combined = password + salt
        hash_obj = hashlib.sha256(combined.encode())
        return hash_obj.hexdigest()

    def register_user(self, username, password):
        """
        Register a new user with hashed password.

        Args:
            username: The username
            password: The plaintext password

        Returns:
            bool: True if registration successful, False if user exists
        """
        if username in self.users:
            return False

        # Generate uid, salt and hash password
        uid = self._generate_uid()
        salt = self._generate_salt()
        password_hash = self._hash_password(password, salt)

        # Store uid, username, salt, and hash (NOT the plaintext password)
        self.users[username] = {
            'uid': uid,
            'username': username,
            'salt': salt,
            'password_hash': password_hash
        }

        self._save_users()
        return True

    def verify_login(self, username, password):
        """
        Verify login by comparing password hashes.

        Args:
            username: The username to verify
            password: The plaintext password to check

        Returns:
            bool: True if login successful, False otherwise
        """
        # Check if user exists
        if username not in self.users:
            return False

        # Get stored salt and hash
        user_data = self.users[username]
        stored_salt = user_data['salt']
        stored_hash = user_data['password_hash']

        # Hash the provided password with the same salt
        input_hash = self._hash_password(password, stored_salt)

        # Compare hashes (constant-time comparison to prevent timing attacks)
        return secrets.compare_digest(input_hash, stored_hash)

    def delete_user(self, username):
        """Delete a user from the system."""
        if username in self.users:
            del self.users[username]
            self._save_users()
            return True
        return False


def main():
    """Main function with interactive menu for login and registration."""
    # Create login verification system
    login_system = LoginVerification()

    while True:
        print("\n" + "=" * 50)
        print("Login Verification System")
        print("=" * 50)
        print("1. Login")
        print("2. Register")
        print("3. Exit")
        print("-" * 50)

        choice = input("Enter number for choice (1. Login, 2. Register, 3. Exit): ")

        if choice == "1":
            # Login
            print("\n--- Login ---")
            username = input("Enter username: ")
            password = input("Enter password: ")

            if login_system.verify_login(username, password):
                print(f"[SUCCESS] Welcome back, {username}!")
                user_data = login_system.users[username]
                print(f"User ID: {user_data['uid']}")
            else:
                print("[LOGIN FAILED] Invalid username or password.")

        elif choice == "2":
            # Register
            print("\n--- Registration ---")
            username = input("Enter new username: ")
            password = input("Enter new password: ")

            if login_system.register_user(username, password):
                user_data = login_system.users[username]
                print(f"[SUCCESS] User '{username}' registered successfully!")
                print(f"Your User ID (UID): {user_data['uid']}")
            else:
                print(f"[FAIL] User '{username}' already exists. Please choose a different username.")

        elif choice == "3":
            # Exit
            print("\nThank you for using the system. Goodbye!")
            break

        else:
            print("\n[ERROR] Invalid choice. Please enter 1, 2, or 3.")


if __name__ == "__main__":
    main()
