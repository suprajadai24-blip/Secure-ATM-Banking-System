
import sqlite3
import hashlib
import os
import secrets
import hmac
import uuid

from pathlib import Path
from datetime import datetime


# Database configuration
DATABASE = Path(__file__).with_name("banking.db")


def get_connection():
    conn = sqlite3.connect(DATABASE, timeout=10)
    conn.row_factory = sqlite3.Row
    return conn


# Initialize database
def initialize_database():
    conn = get_connection()

    try:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS accounts (
                account_no TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                salt BLOB NOT NULL,
                pin_hash BLOB NOT NULL,
                balance INTEGER NOT NULL DEFAULT 0
            )
        """)

        conn.execute("""
            CREATE TABLE IF NOT EXISTS transactions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                transaction_id TEXT NOT NULL,
                account_no TEXT NOT NULL,
                type TEXT NOT NULL,
                amount INTEGER NOT NULL,
                date TEXT NOT NULL,
                other_account TEXT
            )
        """)

        conn.commit()
    finally:
        conn.close()


# Hash PIN
def hash_pin(pin, salt):
    return hashlib.pbkdf2_hmac(
        "sha256",
        pin.encode("utf-8"),
        salt,
        200000
    )


# Create new account
def create_account(name, pin):
    name = name.strip()

    if not name or len(name) > 80:
        return None

    if not pin.isdigit() or len(pin) != 4:
        return None

    salt = os.urandom(16)
    pin_hash = hash_pin(pin, salt)

    conn = get_connection()

    try:
        for _ in range(10):
            account_no = str(secrets.randbelow(90000000) + 10000000)

            try:
                conn.execute(
                    """INSERT INTO accounts
                    (account_no, name, salt, pin_hash, balance)
                    VALUES (?, ?, ?, ?, ?)""",
                    (account_no, name, salt, pin_hash, 0)
                )

                conn.commit()
                return account_no

            except sqlite3.IntegrityError:
                continue

        return None

    finally:
        conn.close()


# Verify login
def verify_login(account_no, pin):
    if not account_no or not pin:
        return None

    conn = get_connection()

    try:
        account = conn.execute(
            "SELECT * FROM accounts WHERE account_no = ?",
            (account_no,)
        ).fetchone()

        if account is None:
            return None

        entered_hash = hash_pin(pin, account["salt"])

        if hmac.compare_digest(
            entered_hash,
            account["pin_hash"]
        ):
            return {
                "account_no": account["account_no"],
                "name": account["name"],
                "balance": account["balance"]
            }

        return None

    finally:
        conn.close()


# Get account details
def get_account(account_no):
    conn = get_connection()

    try:
        return conn.execute(
            """SELECT account_no, name, balance
            FROM accounts WHERE account_no = ?""",
            (account_no,)
        ).fetchone()

    finally:
        conn.close()


# Get transaction history
def get_transactions(account_no):
    conn = get_connection()

    try:
        rows = conn.execute(
            """SELECT transaction_id, type, amount, date, other_account
            FROM transactions
            WHERE account_no = ?
            ORDER BY id DESC""",
            (account_no,)
        ).fetchall()

        return [dict(row) for row in rows]

    finally:
        conn.close()


# Deposit, withdrawal and transfer
def perform_transaction(
    account_no,
    action,
    amount,
    receiver_account=""
):
    action = action.upper()

    if action not in ("DEPOSIT", "WITHDRAW", "TRANSFER"):
        return {
            "status": "ERROR",
            "message": "Invalid transaction type."
        }

    try:
        amount = int(amount)
    except (ValueError, TypeError):
        return {
            "status": "ERROR",
            "message": "Enter a valid amount."
        }

    if amount <= 0 or amount > 1000000:
        return {
            "status": "ERROR",
            "message": "Enter an amount between ₹1 and ₹10,00,000."
        }

    if action == "TRANSFER":
        if not receiver_account or receiver_account == account_no:
            return {
                "status": "ERROR",
                "message": "Enter a different receiver account."
            }

    conn = get_connection()

    try:
        conn.execute("BEGIN IMMEDIATE")

        sender = conn.execute(
            "SELECT balance FROM accounts WHERE account_no = ?",
            (account_no,)
        ).fetchone()

        if sender is None:
            conn.rollback()
            return {
                "status": "ERROR",
                "message": "Account not found."
            }

        if action == "DEPOSIT":
            conn.execute(
                """UPDATE accounts
                SET balance = balance + ?
                WHERE account_no = ?""",
                (amount, account_no)
            )

        elif action == "WITHDRAW":
            if sender["balance"] < amount:
                conn.rollback()
                return {
                    "status": "ERROR",
                    "message": "Insufficient balance."
                }

            conn.execute(
                """UPDATE accounts
                SET balance = balance - ?
                WHERE account_no = ?""",
                (amount, account_no)
            )

        elif action == "TRANSFER":
            receiver = conn.execute(
                "SELECT account_no FROM accounts WHERE account_no = ?",
                (receiver_account,)
            ).fetchone()

            if receiver is None:
                conn.rollback()
                return {
                    "status": "ERROR",
                    "message": "Receiver account not found."
                }

            if sender["balance"] < amount:
                conn.rollback()
                return {
                    "status": "ERROR",
                    "message": "Insufficient balance."
                }

            conn.execute(
                """UPDATE accounts
                SET balance = balance - ?
                WHERE account_no = ?""",
                (amount, account_no)
            )

            conn.execute(
                """UPDATE accounts
                SET balance = balance + ?
                WHERE account_no = ?""",
                (amount, receiver_account)
            )

        transaction_id = str(uuid.uuid4())[:8].upper()
        date = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        conn.execute(
            """INSERT INTO transactions
            (transaction_id, account_no, type, amount, date, other_account)
            VALUES (?, ?, ?, ?, ?, ?)""",
            (
                transaction_id,
                account_no,
                action,
                amount,
                date,
                receiver_account or None
            )
        )

        if action == "TRANSFER":
            conn.execute(
                """INSERT INTO transactions
                (transaction_id, account_no, type, amount, date, other_account)
                VALUES (?, ?, ?, ?, ?, ?)""",
                (
                    transaction_id,
                    receiver_account,
                    "RECEIVED",
                    amount,
                    date,
                    account_no
                )
            )

        conn.commit()

        # Receipt details
        receipt = {
            "transaction_id": transaction_id,
            "type": action,
            "amount": amount,
            "date": date,
            "account_no": account_no,
            "other_account": receiver_account or "-"
        }

        return {
            "status": "SUCCESS",
            "message": "Transaction completed successfully.",
            "receipt": receipt
        }

    except Exception:
        conn.rollback()

        return {
            "status": "ERROR",
            "message": "Transaction could not be completed."
        }

    finally:
        conn.close()
