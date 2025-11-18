import sqlite3
from app import init_db_if_needed, hash_password, encrypt_field, USE_FERNET
import os

DB = "hospital.db"

def seed():
    init_db_if_needed()
    conn = sqlite3.connect(DB)
    cur = conn.cursor()
    # Insert users if not present
    users = [
        ("admin", "admin123", "admin"),
        ("DrBob", "doc123", "doctor"),
        ("Alice_recep", "rec123", "receptionist")
    ]
    for username, pw, role in users:
        cur.execute("SELECT * FROM users WHERE username = ?", (username,))
        if cur.fetchone():
            continue
        pw_hash = hash_password(pw)
        cur.execute("INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)", (username, pw_hash, role))
    # Insert example patients
    patients = [
        ("John Doe", "+1-555-234-4592", "Type II Diabetes"),
        ("Jane Smith", "+1-555-333-1122", "Hypertension"),
    ]
    for name, contact, diag in patients:
        anonymized_name = "ANON_{}".format(os.urandom(2).hex())
        anonymized_contact = "XXX-XXX-" + "".join(ch for ch in contact if ch.isdigit())[-4:]
        encrypted_name = encrypt_field(name) if USE_FERNET else None
        encrypted_contact = encrypt_field(contact) if USE_FERNET else None
        cur.execute("""
            INSERT INTO patients (name, contact, diagnosis, anonymized_name, anonymized_contact, encrypted_name, encrypted_contact, date_added)
            VALUES (?, ?, ?, ?, ?, ?, ?, datetime('now'))
        """, (name, contact, diag, anonymized_name, anonymized_contact, encrypted_name, encrypted_contact))
    conn.commit()
    conn.close()
    print("DB seeded.")

if __name__ == "__main__":
    seed()
