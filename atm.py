"""
Advanced ATM Machine - Streamlit single-file app
Features:
- MySQL integration (mysql-connector-python)
- Secure PIN storage using salted SHA256 hashes
- Create account / Login (by 4-digit PIN + account number)
- Deposit / Withdraw / Transfer / Balance / Transaction history
- Change PIN
- Session handling using st.session_state
- Input validation and friendly UI

Dependencies:
- streamlit
- mysql-connector-python

Run:
streamlit run advanced_atm_streamlit_app.py

Make sure your MySQL database is accessible and update the DB_CONFIG dictionary below.
"""

import streamlit as st
import mysql.connector
import hashlib
import os
import secrets
from datetime import datetime

# --------------------------- Configuration ---------------------------
DB_CONFIG = {
    "host": "localhost",
    "user": "root",
    "password": "JANI0812",
    "database": "atm_machine",
}

# --------------------------- Helpers ---------------------------

def get_db_connection():
    return mysql.connector.connect(
        host=DB_CONFIG["host"],
        user=DB_CONFIG["user"],
        password=DB_CONFIG["password"],
        database=DB_CONFIG["database"],
        autocommit=False,
    )


def create_tables():
    conn = get_db_connection()
    cur = conn.cursor()
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS user_details(
            id INT AUTO_INCREMENT PRIMARY KEY,
            account_no VARCHAR(20) UNIQUE,
            pin_hash VARCHAR(128),
            salt VARCHAR(64),
            info VARCHAR(200),
            balance DECIMAL(12,2) DEFAULT 0
        )
        """
    )
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS history(
            id INT AUTO_INCREMENT PRIMARY KEY,
            account_no VARCHAR(20),
            info VARCHAR(200),
            transaction_type VARCHAR(20),
            amount DECIMAL(12,2),
            time_and_date TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            balance DECIMAL(12,2)
        )
        """
    )
    conn.commit()
    cur.close()
    conn.close()


def generate_salt():
    return secrets.token_hex(16)


def hash_pin(pin: str, salt: str) -> str:
    return hashlib.sha256((pin + salt).encode("utf-8")).hexdigest()


def verify_pin(pin: str, salt: str, pin_hash: str) -> bool:
    return hash_pin(pin, salt) == pin_hash


def create_account(account_no: str, pin: str, name: str) -> bool:
    salt = generate_salt()
    pin_h = hash_pin(pin, salt)
    conn = get_db_connection()
    cur = conn.cursor()
    try:
        cur.execute(
            "INSERT INTO user_details (account_no, pin_hash, salt, info, balance) VALUES (%s, %s, %s, %s, %s)",
            (account_no, pin_h, salt, name, 0.00),
        )
        conn.commit()
        return True
    except mysql.connector.Error as e:
        conn.rollback()
        st.error(f"Database error: {e}")
        return False
    finally:
        cur.close()
        conn.close()


def get_user_by_account(account_no: str):
    conn = get_db_connection()
    cur = conn.cursor()
    cur.execute("SELECT id, account_no, pin_hash, salt, info, balance FROM user_details WHERE account_no = %s", (account_no,))
    row = cur.fetchone()
    cur.close()
    conn.close()
    return row


def record_history(account_no: str, info: str, tx_type: str, amount: float, balance: float):
    conn = get_db_connection()
    cur = conn.cursor()
    cur.execute(
        "INSERT INTO history (account_no, info, transaction_type, amount, balance) VALUES (%s, %s, %s, %s, %s)",
        (account_no, info, tx_type, amount, balance),
    )
    conn.commit()
    cur.close()
    conn.close()


def update_balance(account_no: str, new_balance: float):
    conn = get_db_connection()
    cur = conn.cursor()
    cur.execute("UPDATE user_details SET balance = %s WHERE account_no = %s", (new_balance, account_no))
    conn.commit()
    cur.close()
    conn.close()


def get_history_for_user(account_no: str, limit: int = 50):
    conn = get_db_connection()
    cur = conn.cursor()
    cur.execute(
        "SELECT id, info, transaction_type, amount, time_and_date, balance FROM history WHERE account_no = %s ORDER BY time_and_date DESC LIMIT %s",
        (account_no, limit),
    )
    rows = cur.fetchall()
    cur.close()
    conn.close()
    return rows

# --------------------------- Streamlit UI ---------------------------

st.set_page_config(page_title="IndiCash - Advanced ATM", page_icon="💳")
create_tables()

if "logged_in" not in st.session_state:
    st.session_state["logged_in"] = False
    st.session_state["account_no"] = None
    st.session_state["name"] = None

st.title("IndiCash — Advanced ATM")
st.write("Secure, simple ATM demo built with Streamlit and MySQL.")

# Sidebar - authentication and account management
with st.sidebar:
    st.header("Account")

    if not st.session_state["logged_in"]:
        login_tab = st.selectbox("What would you like to do?", ("Login", "Create account", "Help"))

        if login_tab == "Login":
            with st.form("login_form"):
                account_no = st.text_input("Account Number")
                pin = st.text_input("4-digit PIN", type="password")
                submitted = st.form_submit_button("Login")
                if submitted:
                    if len(pin) != 4 or not pin.isdigit():
                        st.warning("PIN must be exactly 4 digits.")
                    else:
                        user = get_user_by_account(account_no)
                        if user is None:
                            st.error("Account not found.")
                        else:
                            _, acct, pin_hash, salt, info, balance = user
                            if verify_pin(pin, salt, pin_hash):
                                st.session_state["logged_in"] = True
                                st.session_state["account_no"] = acct
                                st.session_state["name"] = info
                                st.success(f"Welcome back, {info}!")
                            else:
                                st.error("Invalid PIN.")

        elif login_tab == "Create account":
            with st.form("create_form"):
                name = st.text_input("Full name")
                account_no = st.text_input("Choose an account number (unique)")
                pin = st.text_input("Choose a 4-digit PIN", type="password")
                pin2 = st.text_input("Confirm PIN", type="password")
                create_sub = st.form_submit_button("Create account")
                if create_sub:
                    if not name or not account_no:
                        st.warning("Name and account number required.")
                    elif len(pin) != 4 or not pin.isdigit():
                        st.warning("PIN must be 4 digits.")
                    elif pin != pin2:
                        st.warning("PINs do not match.")
                    else:
                        ok = create_account(account_no, pin, name)
                        if ok:
                            st.success("Account created successfully. You can now login.")

        else:
            st.markdown("\n**Help**\n - Create account to get started.\n - Account number must be unique.\n - PIN is 4 digits.\n - This demo stores salted hashes, not plaintext PINs.")

    else:
        st.markdown(f"**Logged in as:** {st.session_state['name']}\n**Account:** {st.session_state['account_no']}")
        if st.button("Logout"):
            st.session_state["logged_in"] = False
            st.session_state["account_no"] = None
            st.session_state["name"] = None
            st.experimental_rerun()

# Main area
if not st.session_state["logged_in"]:
    st.info("Please login or create an account from the sidebar to continue.")
else:
    acct = st.session_state["account_no"]
    user_row = get_user_by_account(acct)
    if user_row is None:
        st.error("User not found. Try logging out and logging in again.")
    else:
        _, account_no, *_ , balance = user_row
        st.subheader(f"Hello, {st.session_state['name']}")

        tab = st.radio("Choose transaction", ("Deposit", "Withdraw", "Balance", "Transfer", "Change PIN", "History"))

        if tab == "Deposit":
            with st.form("deposit_form"):
                amount = st.number_input("Amount to deposit", min_value=1.0, format="%.2f")
                note = st.text_input("Note (optional)")
                submitted = st.form_submit_button("Deposit")
                if submitted and amount > 0:
                    user_row = get_user_by_account(acct)
                    curr_balance = float(user_row[5])
                    new_bal = curr_balance + float(amount)
                    update_balance(acct, new_bal)
                    record_history(acct, note or "Deposit via Streamlit", "Deposit", float(amount), new_bal)
                    st.success(f"Deposit successful. New balance: ₹ {new_bal:.2f}")

        elif tab == "Withdraw":
            with st.form("withdraw_form"):
                amount = st.number_input("Amount to withdraw", min_value=1.0, format="%.2f")
                note = st.text_input("Note (optional)")
                submitted = st.form_submit_button("Withdraw")
                if submitted:
                    user_row = get_user_by_account(acct)
                    curr_balance = float(user_row[5])
                    if amount <= 0:
                        st.warning("Enter a valid amount.")
                    elif amount > curr_balance:
                        st.error("Insufficient balance.")
                    else:
                        new_bal = curr_balance - float(amount)
                        update_balance(acct, new_bal)
                        record_history(acct, note or "Cash withdrawal", "Withdraw", float(amount), new_bal)
                        st.success(f"Withdrawal successful. New balance: ₹ {new_bal:.2f}")

        elif tab == "Balance":
            if st.button("Check Balance"):
                user_row = get_user_by_account(acct)
                curr_balance = float(user_row[5])
                st.info(f"Your current balance: ₹ {curr_balance:.2f}")

        elif tab == "Transfer":
            with st.form("transfer_form"):
                to_account = st.text_input("Recipient account number")
                amount = st.number_input("Amount to transfer", min_value=1.0, format="%.2f")
                note = st.text_input("Note (optional)")
                submitted = st.form_submit_button("Transfer")
                if submitted:
                    if to_account == acct:
                        st.warning("Cannot transfer to the same account.")
                    else:
                        from_user = get_user_by_account(acct)
                        to_user = get_user_by_account(to_account)
                        if to_user is None:
                            st.error("Recipient account not found.")
                        else:
                            from_bal = float(from_user[5])
                            if amount <= 0:
                                st.warning("Enter a valid amount.")
                            elif amount > from_bal:
                                st.error("Insufficient balance.")
                            else:
                                to_bal = float(to_user[5]) + float(amount)
                                new_from_bal = from_bal - float(amount)
                                update_balance(to_account, to_bal)
                                update_balance(acct, new_from_bal)
                                record_history(acct, f"Transfer to {to_account}: {note}", "Transfer Out", float(amount), new_from_bal)
                                record_history(to_account, f"Transfer from {acct}: {note}", "Transfer In", float(amount), to_bal)
                                st.success(f"Transferred ₹{amount:.2f} to {to_account}. New balance: ₹{new_from_bal:.2f}")

        elif tab == "Change PIN":
            with st.form("change_pin_form"):
                old_pin = st.text_input("Current PIN", type="password")
                new_pin = st.text_input("New PIN (4 digits)", type="password")
                new_pin2 = st.text_input("Confirm new PIN", type="password")
                submitted = st.form_submit_button("Change PIN")
                if submitted:
                    if not (len(new_pin) == 4 and new_pin.isdigit()):
                        st.warning("New PIN must be 4 digits.")
                    elif new_pin != new_pin2:
                        st.warning("New PINs do not match.")
                    else:
                        user_row = get_user_by_account(acct)
                        _, a, pin_hash, salt, info, bal = user_row
                        if not verify_pin(old_pin, salt, pin_hash):
                            st.error("Current PIN incorrect.")
                        else:
                            new_salt = generate_salt()
                            new_hash = hash_pin(new_pin, new_salt)
                            conn = get_db_connection()
                            cur = conn.cursor()
                            cur.execute("UPDATE user_details SET pin_hash = %s, salt = %s WHERE account_no = %s", (new_hash, new_salt, acct))
                            conn.commit()
                            cur.close()
                            conn.close()
                            st.success("PIN changed successfully.")

        elif tab == "History":
            rows = get_history_for_user(acct, limit=100)
            if not rows:
                st.info("No transactions yet.")
            else:
                for r in rows:
                    _id, info, tx_type, amount, time_and_date, bal = r
                    st.write(f"[{time_and_date}] {tx_type} — {info} — Amount: ₹{float(amount):.2f} — Balance: ₹{float(bal):.2f}")

        st.markdown("---")
        st.write("Safe demo: PINs are salted+hashed, but this is still a demo. For production use stronger key management and TLS for DB connections.")