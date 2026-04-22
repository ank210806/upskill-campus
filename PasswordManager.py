import os
import sqlite3
import hashlib
import random
import string
from cryptography.fernet import Fernet


# ──────────────────────────────────────────────
#  KEY MANAGEMENT
# ──────────────────────────────────────────────

def load_key():
    if not os.path.exists("secret.key"):
        key = Fernet.generate_key()
        with open("secret.key", "wb") as f:
            f.write(key)
    else:
        with open("secret.key", "rb") as f:
            key = f.read()
    return key


def encrypt_password(password, fernet):
    return fernet.encrypt(password.encode()).decode()


def decrypt_password(encrypted_password, fernet):
    return fernet.decrypt(encrypted_password.encode()).decode()


# ──────────────────────────────────────────────
#  DATABASE SETUP
# ──────────────────────────────────────────────

def init_db():
    conn = sqlite3.connect("passwords.db")
    cursor = conn.cursor()
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS passwords (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            website TEXT NOT NULL,
            username TEXT NOT NULL,
            password TEXT NOT NULL
        )
    """)
    conn.commit()
    conn.close()


# ──────────────────────────────────────────────
#  MASTER PASSWORD
# ──────────────────────────────────────────────

def hash_password(password):
    return hashlib.sha256(password.encode()).hexdigest()


def setup_master_password():
    if not os.path.exists("master.hash"):
        print("\n  No master password found. Please set one up.")
        master = input("  Set master password: ")
        confirm = input("  Confirm master password: ")
        if master != confirm:
            print("  Passwords do not match. Try again.")
            return False
        with open("master.hash", "w") as f:
            f.write(hash_password(master))
        print("  Master password set successfully!")
    return True


def verify_master_password():
    with open("master.hash", "r") as f:
        stored_hash = f.read()
    attempts = 3
    while attempts > 0:
        master = input("\n  Enter master password: ")
        if hash_password(master) == stored_hash:
            print("  Access granted!\n")
            return True
        else:
            attempts -= 1
            print(f"  Wrong password. {attempts} attempt(s) left.")
    print("  Too many failed attempts. Exiting.")
    return False


# ──────────────────────────────────────────────
#  PASSWORD OPERATIONS
# ──────────────────────────────────────────────

def add_password(fernet):
    print("\n  -- Add New Password --")
    website = input("  Website name: ").strip()
    username = input("  Username/Email: ").strip()
    choice = input("  Generate a strong password? (y/n): ").strip().lower()
    if choice == "y":
        length = input("  Password length (default 12): ").strip()
        length = int(length) if length.isdigit() else 12
        password = generate_password(length)
        print(f"  Generated password: {password}")
    else:
        password = input("  Enter password: ").strip()

    encrypted = encrypt_password(password, fernet)
    conn = sqlite3.connect("passwords.db")
    cursor = conn.cursor()
    cursor.execute("INSERT INTO passwords (website, username, password) VALUES (?, ?, ?)",
                   (website, username, encrypted))
    conn.commit()
    conn.close()
    print("  Password saved successfully!")


def retrieve_password(fernet):
    print("\n  -- Retrieve Password --")
    website = input("  Enter website name to search: ").strip()
    conn = sqlite3.connect("passwords.db")
    cursor = conn.cursor()
    cursor.execute("SELECT username, password FROM passwords WHERE website = ?", (website,))
    result = cursor.fetchone()
    conn.close()
    if result:
        username, encrypted_password = result
        password = decrypt_password(encrypted_password, fernet)
        print(f"\n  Website : {website}")
        print(f"  Username: {username}")
        print(f"  Password: {password}")
    else:
        print(f"  No entry found for '{website}'.")


def delete_password():
    print("\n  -- Delete Password --")
    website = input("  Enter website name to delete: ").strip()
    conn = sqlite3.connect("passwords.db")
    cursor = conn.cursor()
    cursor.execute("SELECT id FROM passwords WHERE website = ?", (website,))
    result = cursor.fetchone()
    if result:
        cursor.execute("DELETE FROM passwords WHERE website = ?", (website,))
        conn.commit()
        print(f"  Entry for '{website}' deleted successfully.")
    else:
        print(f"  No entry found for '{website}'.")
    conn.close()


def view_all_passwords(fernet):
    print("\n  -- All Saved Passwords --")
    conn = sqlite3.connect("passwords.db")
    cursor = conn.cursor()
    cursor.execute("SELECT website, username, password FROM passwords")
    rows = cursor.fetchall()
    conn.close()
    if rows:
        print(f"\n  {'Website':<20} {'Username':<25} {'Password'}")
        print("  " + "-" * 60)
        for row in rows:
            website, username, encrypted_password = row
            password = decrypt_password(encrypted_password, fernet)
            print(f"  {website:<20} {username:<25} {password}")
    else:
        print("  No passwords saved yet.")


def generate_password(length=12):
    characters = string.ascii_letters + string.digits + "!@#$%&*?"
    password = ''.join(random.choice(characters) for _ in range(length))
    return password


# ──────────────────────────────────────────────
#  MAIN MENU
# ──────────────────────────────────────────────

def main():
    print("=" * 45)
    print("        PASSWORD MANAGER")
    print("=" * 45)

    key = load_key()
    fernet = Fernet(key)
    init_db()

    if not setup_master_password():
        return
    if not verify_master_password():
        return

    while True:
        print("\n  MENU")
        print("  1. Add a password")
        print("  2. Retrieve a password")
        print("  3. View all passwords")
        print("  4. Delete a password")
        print("  5. Generate a random password")
        print("  6. Exit")
        choice = input("\n  Enter your choice (1-6): ").strip()

        if choice == "1":
            add_password(fernet)
        elif choice == "2":
            retrieve_password(fernet)
        elif choice == "3":
            view_all_passwords(fernet)
        elif choice == "4":
            delete_password()
        elif choice == "5":
            length = input("  Enter password length (default 12): ").strip()
            length = int(length) if length.isdigit() else 12
            print(f"  Generated password: {generate_password(length)}")
        elif choice == "6":
            print("\n  Goodbye!")
            break
        else:
            print("  Invalid choice. Please enter a number between 1 and 6.")


if __name__ == "__main__":
    main()
