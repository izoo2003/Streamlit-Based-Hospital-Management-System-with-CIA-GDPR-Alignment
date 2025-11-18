# app.py
import streamlit as st
import sqlite3
from sqlite3 import Error
import hashlib
import bcrypt
from cryptography.fernet import Fernet
import pandas as pd
import csv
import io
import time
from datetime import datetime
import os
import traceback
import random

#Config
DB_PATH = "hospital.db"
USE_FERNET = True   # (bonus)
FERNET_KEY_PATH = "fernet.key"

#Fernet Part
def load_or_create_fernet_key(path=FERNET_KEY_PATH):
    if not USE_FERNET:
        return None
    if os.path.exists(path):
        with open(path, "rb") as f:
            return f.read()
    else:
        key = Fernet.generate_key()
        with open(path, "wb") as f:
            f.write(key)
        return key

FERNET_KEY = load_or_create_fernet_key()
FERNET = Fernet(FERNET_KEY) if FERNET_KEY else None

APP_START = time.time()

#DB Functions
def get_conn():
    try:
        conn = sqlite3.connect(DB_PATH, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        return conn
    except Error as e:
        st.error(f"DB Connection Error: {e}")
        raise

def init_db_if_needed():
    conn = get_conn()
    cur = conn.cursor()
    # users table
    cur.execute("""
    CREATE TABLE IF NOT EXISTS users (
        user_id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE NOT NULL,
        password_hash BLOB NOT NULL,
        role TEXT NOT NULL
    );
    """)
    # patients
    cur.execute("""
    CREATE TABLE IF NOT EXISTS patients (
        patient_id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT,
        contact TEXT,
        diagnosis TEXT,
        anonymized_name TEXT,
        anonymized_contact TEXT,
        encrypted_name BLOB,
        encrypted_contact BLOB,
        date_added TEXT
    );
    """)
    # logs
    cur.execute("""
    CREATE TABLE IF NOT EXISTS logs (
        log_id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER,
        username TEXT,
        role TEXT,
        action TEXT,
        timestamp TEXT,
        details TEXT
    );
    """)
    conn.commit()
    conn.close()

#password functions
def hash_password(plain_pw: str) -> bytes:
    salt = bcrypt.gensalt()
    return bcrypt.hashpw(plain_pw.encode(), salt)

def verify_password(plain_pw: str, pw_hash: bytes) -> bool:
    try:
        return bcrypt.checkpw(plain_pw.encode(), pw_hash)
    except Exception:
        return False

#Masking
def mask_name(name: str) -> str:
    return f"ANON_{random.randint(1000,9999)}"

def mask_contact(contact: str) -> str:
    digits = "".join(ch for ch in contact if ch.isdigit())
    if len(digits) >= 4:
        masked = "XXX-XXX-" + digits[-4:]
        return masked
    else:
        return "XXX-XXX-XXXX"

def encrypt_field(value: str) -> bytes:
    if not USE_FERNET or not FERNET:
        return None
    return FERNET.encrypt(value.encode())

def decrypt_field(value: bytes) -> str:
    if not USE_FERNET or not FERNET or value is None:
        return ""
    return FERNET.decrypt(value).decode()

def audit_log(user_id, username, role, action, details=""):
    try:
        conn = get_conn()
        cur = conn.cursor()
        ts = datetime.utcnow().isoformat()
        cur.execute(
            "INSERT INTO logs (user_id, username, role, action, timestamp, details) VALUES (?, ?, ?, ?, ?, ?)",
            (user_id, username, role, action, ts, details)
        )
        conn.commit()
        conn.close()
    except Exception as e:
        st.error("Failed to write audit log.")
        print("Audit log error:", e)

# RBAC Functions
def get_user(username):
    conn = get_conn()
    cur = conn.cursor()
    cur.execute("SELECT * FROM users WHERE username = ?", (username,))
    row = cur.fetchone()
    conn.close()
    return row

def get_patients(show_raw=False):
    conn = get_conn()
    cur = conn.cursor()
    cur.execute("SELECT * FROM patients")
    rows = cur.fetchall()
    conn.close()
    results = []
    for r in rows:
        item = dict(r)
        #Decrypting condition
        if show_raw and USE_FERNET:
            try:
                item['name'] = decrypt_field(item.get('encrypted_name'))
                item['contact'] = decrypt_field(item.get('encrypted_contact'))
            except Exception:
                pass
        results.append(item)
    return results

def get_logs():
    conn = get_conn()
    cur = conn.cursor()
    cur.execute("SELECT * FROM logs ORDER BY timestamp DESC")
    rows = cur.fetchall()
    conn.close()
    return [dict(r) for r in rows]

# CRUD functions
def add_patient(name, contact, diagnosis, added_by_user):
    try:
        anonymized_name = mask_name(name)
        anonymized_contact = mask_contact(contact)
        encrypted_name = encrypt_field(name) if USE_FERNET else None
        encrypted_contact = encrypt_field(contact) if USE_FERNET else None
        ts = datetime.utcnow().isoformat()
        conn = get_conn()
        cur = conn.cursor()
        cur.execute("""
            INSERT INTO patients (name, contact, diagnosis, anonymized_name, anonymized_contact, encrypted_name, encrypted_contact, date_added)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """, (name, contact, diagnosis, anonymized_name, anonymized_contact, encrypted_name, encrypted_contact, ts))
        conn.commit()
        conn.close()
        audit_log(added_by_user['user_id'], added_by_user['username'], added_by_user['role'], "add_patient", f"patient: {anonymized_name}")
        return True
    except Exception as e:
        st.error("Failed to add patient. " + str(e))
        traceback.print_exc()
        return False

def update_patient(patient_id, name, contact, diagnosis, user):
    try:
        anonymized_name = mask_name(name)
        anonymized_contact = mask_contact(contact)
        encrypted_name = encrypt_field(name) if USE_FERNET else None
        encrypted_contact = encrypt_field(contact) if USE_FERNET else None
        conn = get_conn()
        cur = conn.cursor()
        cur.execute("""
            UPDATE patients SET name=?, contact=?, diagnosis=?, anonymized_name=?, anonymized_contact=?, encrypted_name=?, encrypted_contact=? WHERE patient_id=?
        """, (name, contact, diagnosis, anonymized_name, anonymized_contact, encrypted_name, encrypted_contact, patient_id))
        conn.commit()
        conn.close()
        audit_log(user['user_id'], user['username'], user['role'], "update_patient", f"patient_id: {patient_id}")
        return True
    except Exception as e:
        st.error("Failed to update patient. " + str(e))
        return False

def anonymize_all(admin_user):
    try:
        conn = get_conn()
        cur = conn.cursor()
        cur.execute("SELECT patient_id, name, contact FROM patients")
        rows = cur.fetchall()
        for r in rows:
            pid = r['patient_id']
            name = r['name'] or ""
            contact = r['contact'] or ""
            cur.execute("""
                UPDATE patients SET anonymized_name=?, anonymized_contact=? WHERE patient_id=?
            """, (mask_name(name), mask_contact(contact), pid))
        conn.commit()
        conn.close()
        audit_log(admin_user['user_id'], admin_user['username'], admin_user['role'], "anonymize_all", "Bulk anonymization performed")
        return True
    except Exception as e:
        st.error("Anonymization failed: " + str(e))
        return False

def export_table_csv(table_name):
    try:
        conn = get_conn()
        cur = conn.cursor()
        cur.execute(f"SELECT * FROM {table_name}")
        rows = cur.fetchall()
        df = pd.DataFrame(rows)
        conn.close()
        return df.to_csv(index=False).encode('utf-8')
    except Exception as e:
        st.error("Export failed: " + str(e))
        return None

def login_ui():
    st.sidebar.title("Sign in")
    username = st.sidebar.text_input("Username")
    password = st.sidebar.text_input("Password", type="password")
    if st.sidebar.button("Login"):
        user_row = get_user(username)
        if user_row:
            pw_hash = user_row['password_hash']
            if verify_password(password, pw_hash):
                st.session_state['user'] = {'user_id': user_row['user_id'], 'username': user_row['username'], 'role': user_row['role']}
                audit_log(user_row['user_id'], username, user_row['role'], "login", "Successful login")
                st.experimental_rerun()
            else:
                audit_log(None, username, None, "failed_login", "Wrong password")
                st.sidebar.error("Invalid credentials")
        else:
            audit_log(None, username, None, "failed_login", "Username not found")
            st.sidebar.error("Invalid credentials")

def logout():
    if 'user' in st.session_state:
        audit_log(st.session_state['user']['user_id'], st.session_state['user']['username'], st.session_state['user']['role'], "logout", "")
        del st.session_state['user']
    st.experimental_rerun()


def main():
    st.set_page_config(page_title="Mini Hospital Management (GDPR-CIA)", layout="wide")
    st.title("GDPR-Compliant Mini Hospital Management System — CIA Triad Demo")

    try:
        init_db_if_needed()
    except Exception as e:
        st.error("Initialization failed: " + str(e))
        return

    # Login or show user
    if 'user' not in st.session_state:
        login_ui()
        st.info("Use the sidebar to login. If DB empty run `db_init.py` to create sample users.")
        show_uptime_footer()
        return

    user = st.session_state['user']
    st.sidebar.write(f"Signed in as: **{user['username']}** ({user['role']})")
    if st.sidebar.button("Logout"):
        logout()

    # Role-based UI
    role = user['role']
    st.markdown(f"### Role: {role}")

    tabs = st.tabs(["Patients", "Add Patient", "Audit Log", "Admin Tools", "System"])
    with tabs[0]:
        st.header("Patients")
        try:
            patients = get_patients(show_raw=(role == 'admin'))  # admin can see raw if fernet enabled
            df_display = []
            for p in patients:
                row = {
                    "patient_id": p['patient_id'],
                    "diagnosis": p['diagnosis'],
                    "date_added": p['date_added']
                }
                # Role-based visibility
                if role == 'admin':
                    row['name'] = p.get('name')
                    row['contact'] = p.get('contact')
                    row['anonymized_name'] = p.get('anonymized_name')
                    row['anonymized_contact'] = p.get('anonymized_contact')
                elif role == 'doctor':
                    row['name'] = p.get('anonymized_name')
                    row['contact'] = p.get('anonymized_contact')
                elif role == 'receptionist':
                    row['name'] = "REDACTED"
                    row['contact'] = "REDACTED"
                df_display.append(row)
            df = pd.DataFrame(df_display)
            st.dataframe(df)
            if role == 'admin' and USE_FERNET:
                st.caption("Admin can view raw fields because reversible encryption is enabled.")
        except Exception as e:
            st.error("Failed to load patients: " + str(e))

        if role in ('admin', 'receptionist'):
            st.subheader("Edit a patient")
            pid = st.number_input("Patient ID to edit", min_value=1, step=1)
            if st.button("Load patient for editing"):
                try:
                    conn = get_conn()
                    cur = conn.cursor()
                    cur.execute("SELECT * FROM patients WHERE patient_id = ?", (pid,))
                    r = cur.fetchone()
                    conn.close()
                    if r:
                        st.session_state['editing'] = dict(r)
                        st.success("Loaded patient into the Add/Edit form below.")
                    else:
                        st.error("Patient not found.")
                except Exception as e:
                    st.error("Error loading patient: " + str(e))

    with tabs[1]:
        st.header("Add / Edit Patient")
        editing = st.session_state.get('editing')
        if editing:
            st.info(f"Editing patient id {editing['patient_id']}")
            name = st.text_input("Name", value=editing.get('name',''))
            contact = st.text_input("Contact", value=editing.get('contact',''))
            diagnosis = st.text_input("Diagnosis", value=editing.get('diagnosis',''))
            if st.button("Save changes"):
                user_row = get_user(user['username'])
                ok = update_patient(editing['patient_id'], name, contact, diagnosis, user_row)
                if ok:
                    st.success("Patient updated.")
                    del st.session_state['editing']
                    audit_log(user_row['user_id'], user_row['username'], user_row['role'], "edit_patient", f"id:{editing['patient_id']}")
                    st.experimental_rerun()
        else:
            name = st.text_input("Name")
            contact = st.text_input("Contact")
            diagnosis = st.text_input("Diagnosis")
            if st.button("Add patient"):
                user_row = get_user(user['username'])
                ok = add_patient(name, contact, diagnosis, user_row)
                if ok:
                    st.success("Patient added.")

    with tabs[2]:
        st.header("Integrity Audit Log")
        if role != 'admin':
            st.warning("Audit logs are visible only to Admin.")
        else:
            try:
                logs = get_logs()
                df = pd.DataFrame(logs)
                st.dataframe(df)
                csv_bytes = export_table_csv("logs")
                if csv_bytes:
                    st.download_button("Download logs (CSV)", data=csv_bytes, file_name="logs.csv", mime="text/csv")
            except Exception as e:
                st.error("Unable to load logs: " + str(e))


    with tabs[3]:
        st.header("Admin Tools")
        if role != 'admin':
            st.info("Admin tools are restricted to Admin role.")
        else:
            if st.button("Anonymize All Sensitive Fields"):
                admin_row = get_user(user['username'])
                ok = anonymize_all(admin_row)
                if ok:
                    st.success("All records anonymized.")
            st.markdown("---")
            st.subheader("Export Tables")
            for t in ["patients", "logs", "users"]:
                if st.button(f"Export {t} to CSV"):
                    csv_bytes = export_table_csv(t)
                    if csv_bytes:
                        st.download_button(f"Download {t}.csv", data=csv_bytes, file_name=f"{t}.csv", mime="text/csv")

    with tabs[4]:
        st.header("System Status & Availability")
        show_uptime_footer(detailed=True)
        st.subheader("DB Connectivity Test")
        try:
            conn = get_conn()
            cur = conn.cursor()
            cur.execute("SELECT COUNT(*) as c FROM patients")
            c = cur.fetchone()['c']
            conn.close()
            st.success(f"Database responsive. Patients count = {c}")
        except Exception as e:
            st.error("Database test failed: " + str(e))
        st.subheader("Last DB modified time")
        try:
            mtime = os.path.getmtime(DB_PATH)
            st.write("Last DB modified (UTC):", datetime.utcfromtimestamp(mtime).isoformat())
        except Exception:
            st.write("Unknown (DB file missing).")

    # footer: GDPR note
    st.markdown("---")
    st.caption("GDPR: Personal data masked/encrypted; logs record access and actions. Admin-only audit logs. System demonstrates Confidentiality, Integrity, Availability.")
    return

def show_uptime_footer(detailed=False):
    uptime_seconds = int(time.time() - APP_START)
    uptime_str = str(datetime.utcfromtimestamp(uptime_seconds).strftime("%H:%M:%S"))
    if detailed:
        st.write(f"App uptime: {uptime_seconds} seconds (~{uptime_str})")
    else:
        st.caption(f"App started: {datetime.utcfromtimestamp(APP_START).isoformat()} (uptime {uptime_seconds}s)")

if __name__ == "__main__":
    try:
        main()
    except Exception as e:
        st.error("Unhandled application error. See console for traceback.")
        traceback.print_exc()
