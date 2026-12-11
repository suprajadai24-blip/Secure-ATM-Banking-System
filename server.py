
import os
import socket
import json
import struct
import hashlib
import hmac
import uuid

from datetime import datetime
from decimal import Decimal, InvalidOperation
from cryptography.fernet import Fernet, InvalidToken


HOST = "127.0.0.1"
PORT = 65432
MAX_MESSAGE_SIZE = 100000

key = os.environ.get("ATM_FERNET_KEY")

if not key:
    raise RuntimeError("ATM_FERNET_KEY is not set.")

cipher = Fernet(key.encode("utf-8"))


# PIN security

def create_pin_hash(pin, salt):
    return hashlib.pbkdf2_hmac(
        "sha256",
        pin.encode("utf-8"),
        salt,
        200000
    )


def create_account(name, pin, balance):
    salt = os.urandom(16)

    return {
        "name": name,
        "salt": salt,
        "pin_hash": create_pin_hash(pin, salt),
        "balance": balance
    }


# Balances are stored in paise.

accounts = {
    "1001": create_account("Aarav Sharma", "1234", 1500000),
    "1002": create_account("Priya Nair", "5678", 2500000),
    "1003": create_account("Rohan Verma", "9999", 500000)
}

transaction_history = {
    account_no: [] for account_no in accounts
}


# Transaction history

def record_transaction(
    account_no,
    action,
    amount_paise,
    transaction_id,
    date,
    other_account=""
):
    transaction = {
        "transaction_id": transaction_id,
        "type": action,
        "amount": f"₹{Decimal(amount_paise) / 100:,.2f}",
        "date": date,
        "other_account": other_account
    }

    transaction_history[account_no].insert(0, transaction)
    transaction_history[account_no] = transaction_history[account_no][:50]

    return transaction


# Validate amount

def validate_amount(value):
    try:
        amount = Decimal(str(value))

        if not amount.is_finite():
            return None

        if amount <= 0 or amount > Decimal("100000"):
            return None

        amount_paise = int(amount * 100)

        if amount * 100 != amount_paise:
            return None

        return amount_paise

    except (InvalidOperation, ValueError, TypeError):
        return None


# Network message functions

def receive_exact(conn, length):
    data = b""

    while len(data) < length:
        chunk = conn.recv(length - len(data))

        if not chunk:
            raise ConnectionError("Client disconnected.")

        data += chunk

    return data


def receive_message(conn):
    header = receive_exact(conn, 4)
    message_length = struct.unpack("!I", header)[0]

    if message_length <= 0 or message_length > MAX_MESSAGE_SIZE:
        raise ValueError("Invalid message size.")

    encrypted_data = receive_exact(conn, message_length)
    decrypted_data = cipher.decrypt(encrypted_data)

    return json.loads(decrypted_data.decode("utf-8"))


def send_message(conn, data):
    json_data = json.dumps(data).encode("utf-8")
    encrypted_data = cipher.encrypt(json_data)
    header = struct.pack("!I", len(encrypted_data))

    conn.sendall(header + encrypted_data)


# Process requests

def process_request(request, session):

    action = request.get("action", "").upper()

    # LOGIN

    if action == "LOGIN":

        account_no = str(request.get("account_no", "")).strip()
        pin = str(request.get("pin", ""))

        account = accounts.get(account_no)

        if account is None:
            return {
                "status": "ERROR",
                "message": "Invalid account number or PIN."
            }

        entered_hash = create_pin_hash(pin, account["salt"])

        if not hmac.compare_digest(entered_hash, account["pin_hash"]):
            return {
                "status": "ERROR",
                "message": "Invalid account number or PIN."
            }

        session["account_no"] = account_no

        return {
            "status": "SUCCESS",
            "message": "Login successful.",
            "account_no": account_no,
            "name": account["name"]
        }

    # LOGOUT

    if action == "EXIT":
        session["account_no"] = None

        return {
            "status": "SUCCESS",
            "message": "Logged out successfully."
        }

    # Check login

    account_no = session.get("account_no")

    if not account_no or account_no not in accounts:
        return {
            "status": "ERROR",
            "message": "Please login first."
        }

    account = accounts[account_no]

    # BALANCE

    if action == "BALANCE":

        balance = Decimal(account["balance"]) / 100

        return {
            "status": "SUCCESS",
            "message": f"Current balance: ₹{balance:,.2f}",
            "balance": f"₹{balance:,.2f}"
        }

    # HISTORY

    if action == "HISTORY":

        return {
            "status": "SUCCESS",
            "message": "Transaction history retrieved.",
            "transactions": transaction_history[account_no]
        }

    # DEPOSIT, WITHDRAW, TRANSFER

    if action in ("DEPOSIT", "WITHDRAW", "TRANSFER"):

        amount_paise = validate_amount(request.get("amount", ""))

        if amount_paise is None:
            return {
                "status": "ERROR",
                "message": "Enter a valid amount between ₹0.01 and ₹100000, with at most 2 decimal places."
            }

        transaction_id = uuid.uuid4().hex[:12].upper()

        transaction_date = datetime.now().strftime(
            "%d-%m-%Y %I:%M:%S %p"
        )

        formatted_amount = f"₹{Decimal(amount_paise) / 100:,.2f}"

        # DEPOSIT

        if action == "DEPOSIT":

            account["balance"] += amount_paise

            record_transaction(
                account_no,
                "DEPOSIT",
                amount_paise,
                transaction_id,
                transaction_date
            )

            return {
                "status": "SUCCESS",
                "message": f"{formatted_amount} deposited successfully.",
                "receipt": {
                    "transaction_id": transaction_id,
                    "type": "DEPOSIT",
                    "account_no": account_no,
                    "account_name": account["name"],
                    "amount": formatted_amount,
                    "date": transaction_date,
                    "status": "SUCCESS"
                }
            }

        # WITHDRAW

        if action == "WITHDRAW":

            if amount_paise > account["balance"]:
                return {
                    "status": "ERROR",
                    "message": "Insufficient balance."
                }

            account["balance"] -= amount_paise

            record_transaction(
                account_no,
                "WITHDRAW",
                amount_paise,
                transaction_id,
                transaction_date
            )

            return {
                "status": "SUCCESS",
                "message": f"{formatted_amount} withdrawn successfully.",
                "receipt": {
                    "transaction_id": transaction_id,
                    "type": "WITHDRAW",
                    "account_no": account_no,
                    "account_name": account["name"],
                    "amount": formatted_amount,
                    "date": transaction_date,
                    "status": "SUCCESS"
                }
            }

        # TRANSFER

        if action == "TRANSFER":

            receiver_no = str(
                request.get("receiver_account", "")
            ).strip()

            receiver = accounts.get(receiver_no)

            if receiver is None:
                return {
                    "status": "ERROR",
                    "message": "Recipient account does not exist."
                }

            if receiver_no == account_no:
                return {
                    "status": "ERROR",
                    "message": "You cannot transfer money to your own account."
                }

            if amount_paise > account["balance"]:
                return {
                    "status": "ERROR",
                    "message": "Insufficient balance."
                }

            # Update both accounts together.

            account["balance"] -= amount_paise
            receiver["balance"] += amount_paise

            record_transaction(
                account_no,
                "TRANSFER_OUT",
                amount_paise,
                transaction_id,
                transaction_date,
                receiver_no
            )

            record_transaction(
                receiver_no,
                "TRANSFER_IN",
                amount_paise,
                transaction_id,
                transaction_date,
                account_no
            )

            return {
                "status": "SUCCESS",
                "message": f"{formatted_amount} transferred successfully.",
                "receipt": {
                    "transaction_id": transaction_id,
                    "type": "TRANSFER",
                    "from_account": account_no,
                    "from_name": account["name"],
                    "to_account": receiver_no,
                    "to_name": receiver["name"],
                    "amount": formatted_amount,
                    "date": transaction_date,
                    "status": "SUCCESS"
                }
            }

    return {
        "status": "ERROR",
        "message": "Invalid action."
    }


# Start TCP server

def start_server():

    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)

    server.setsockopt(
        socket.SOL_SOCKET,
        socket.SO_REUSEADDR,
        1
    )

    server.bind((HOST, PORT))
    server.listen(5)

    print("====================================")
    print(" SECURE ATM BANKING SERVER STARTED")
    print("====================================")
    print(f"Host: {HOST}")
    print(f"Port: {PORT}")
    print("Waiting for client connections...")

    try:
        while True:

            conn, address = server.accept()
            print(f"\nConnected to client: {address}")

            session = {"account_no": None}

            with conn:

                while True:

                    try:
                        request = receive_message(conn)

                        response = process_request(request, session)

                        send_message(conn, response)

                        if request.get("action", "").upper() == "EXIT":
                            break

                    except (ConnectionError, OSError):
                        print("Client disconnected.")
                        break

                    except (
                        InvalidToken,
                        ValueError,
                        json.JSONDecodeError
                    ):
                        print("Invalid or unreadable client message.")
                        break

                    except Exception as error:
                        print("Server error:", error)
                        break

            print("Connection closed.")

    except KeyboardInterrupt:
        print("\nServer shutting down.")

    finally:
        server.close()


if __name__ == "__main__":
    start_server()
