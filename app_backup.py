
import os
import socket
import json
import struct

from flask import (
    Flask,
    render_template,
    request,
    redirect,
    url_for,
    session,
    flash
)

from cryptography.fernet import Fernet


# Flask configuration

app = Flask(__name__)

app.secret_key = os.environ.get("FLASK_SECRET_KEY")

if not app.secret_key:
    raise RuntimeError("FLASK_SECRET_KEY environment variable is missing.")


# Fernet encryption

key = os.environ.get("ATM_FERNET_KEY")

if not key:
    raise RuntimeError("ATM_FERNET_KEY environment variable is missing.")

cipher = Fernet(key.encode("utf-8"))


# TCP server configuration

HOST = "127.0.0.1"
PORT = 65432

tcp_connection = None


# Connect to TCP server

def connect_to_server():

    global tcp_connection

    if tcp_connection is None:

        tcp_connection = socket.socket(
            socket.AF_INET,
            socket.SOCK_STREAM
        )

        tcp_connection.connect((HOST, PORT))

    return tcp_connection


# Receive exact message

def receive_exact(sock, length):

    data = b""

    while len(data) < length:

        chunk = sock.recv(length - len(data))

        if not chunk:
            raise ConnectionError("Server disconnected.")

        data += chunk

    return data


# Send encrypted request

def send_request(data):

    global tcp_connection

    try:

        sock = connect_to_server()

        message = json.dumps(data).encode("utf-8")
        encrypted_message = cipher.encrypt(message)

        sock.sendall(
            struct.pack("!I", len(encrypted_message))
        )

        sock.sendall(encrypted_message)

        response_length = struct.unpack(
            "!I",
            receive_exact(sock, 4)
        )[0]

        if response_length <= 0 or response_length > 100000:
            raise ValueError("Invalid response size.")

        encrypted_response = receive_exact(
            sock,
            response_length
        )

        decrypted_response = cipher.decrypt(encrypted_response)

        return json.loads(decrypted_response.decode("utf-8"))

    except Exception:

        if tcp_connection is not None:

            try:
                tcp_connection.close()
            except OSError:
                pass

        tcp_connection = None
        raise


# Login page

@app.route("/", methods=["GET", "POST"])
def login():

    if request.method == "POST":

        account_no = request.form.get(
            "account_no", ""
        ).strip()

        pin = request.form.get(
            "pin", ""
        ).strip()

        if not account_no or not pin:
            flash("Please enter account number and PIN.", "error")
            return redirect(url_for("login"))

        try:

            response = send_request({
                "action": "LOGIN",
                "account_no": account_no,
                "pin": pin
            })

            if response.get("status") == "SUCCESS":

                session.clear()

                session["logged_in"] = True
                session["account_no"] = account_no
                session["account_name"] = response.get("name", "")

                flash("Login successful.", "success")

                return redirect(url_for("dashboard"))

            flash(
                response.get("message", "Login failed."),
                "error"
            )

        except Exception:

            flash(
                "Cannot connect to ATM server. "
                "Make sure server.py is running.",
                "error"
            )

        return redirect(url_for("login"))

    return render_template("login.html")


# Banking dashboard

@app.route("/dashboard", methods=["GET", "POST"])
def dashboard():

    if not session.get("logged_in"):
        return redirect(url_for("login"))

    if request.method == "POST":

        action = request.form.get("action", "").upper()

        if action in ("DEPOSIT", "WITHDRAW", "TRANSFER"):

            amount = request.form.get("amount", "").strip()

            request_data = {
                "action": action,
                "amount": amount
            }

            if action == "TRANSFER":

                receiver_account = request.form.get(
                    "receiver_account", ""
                ).strip()

                request_data["receiver_account"] = receiver_account

            try:

                response = send_request(request_data)
                print("ATM TRANSACTION RESPONSE:", response)

                if response.get("status") == "SUCCESS":

                    session["receipt"] = response.get("receipt")

                    flash(
                        response.get(
                            "message",
                            "Transaction successful."
                        ),
                        "success"
                    )

                else:

                    flash(
                        response.get(
                            "message",
                            "Transaction failed."
                        ),
                        "error"
                    )

            except Exception:

                flash(
                    "Transaction failed. Please check the ATM server.",
                    "error"
                )

        else:
            flash("Invalid transaction request.", "error")

        return redirect(url_for("dashboard"))

    # Get balance and transaction history

    balance = "Balance unavailable."
    transactions = []

    try:

        balance_response = send_request({
            "action": "BALANCE"
        })

        if balance_response.get("status") == "SUCCESS":
            balance = balance_response.get("balance", "Unavailable")

        history_response = send_request({
            "action": "HISTORY"
        })

        if history_response.get("status") == "SUCCESS":
            transactions = history_response.get("transactions", [])

    except Exception:

        flash(
            "Could not connect to ATM server.",
            "error"
        )

    receipt = session.pop("receipt", None)

    return render_template(
        "dashboard.html",
        balance=balance,
        transactions=transactions,
        receipt=receipt,
        account_no=session.get("account_no"),
        account_name=session.get("account_name")
    )


# Logout

@app.route("/logout")
def logout():

    global tcp_connection

    if session.get("logged_in"):

        try:
            send_request({"action": "EXIT"})
        except Exception:
            pass

    if tcp_connection is not None:

        try:
            tcp_connection.close()
        except OSError:
            pass

    tcp_connection = None

    session.clear()

    flash("You have logged out successfully.", "success")

    return redirect(url_for("login"))


# Run Flask application

if __name__ == "__main__":

    app.run(
        host="127.0.0.1",
        port=5000,
        debug=False
    )
