
import os

from flask import (
    Flask,
    render_template,
    request,
    redirect,
    url_for,
    session,
    flash
)

from database import (
    initialize_database,
    create_account,
    verify_login,
    get_account,
    get_transactions,
    perform_transaction
)


# Flask configuration
app = Flask(__name__)

app.secret_key = os.environ.get("FLASK_SECRET_KEY")

if not app.secret_key:
    raise RuntimeError("FLASK_SECRET_KEY environment variable is missing.")


# Initialize database
initialize_database()


# Login
@app.route("/", methods=["GET", "POST"])
def login():

    if request.method == "POST":

        account_no = request.form.get(
            "account_no", ""
        ).strip()

        pin = request.form.get(
            "pin", ""
        ).strip()

        account = verify_login(account_no, pin)

        if account:

            session.clear()

            session["account_no"] = account["account_no"]
            session["account_name"] = account["name"]

            flash("Login successful!", "success")

            return redirect(url_for("dashboard"))

        flash("Invalid account number or PIN.", "error")

    return render_template("login.html")


# Registration
@app.route("/register", methods=["GET", "POST"])
def register():

    if request.method == "POST":

        name = request.form.get("name", "").strip()
        pin = request.form.get("pin", "").strip()

        account_no = create_account(name, pin)

        if account_no:

            flash(
                f"Account created successfully! Your account number is {account_no}.",
                "success"
            )

            return redirect(url_for("login"))

        flash(
            "Please enter a valid name and a 4-digit PIN.",
            "error"
        )

    return render_template("register.html")


# Dashboard
@app.route("/dashboard")
def dashboard():

    if "account_no" not in session:
        return redirect(url_for("login"))

    account_no = session["account_no"]

    account = get_account(account_no)

    if account is None:
        session.clear()
        return redirect(url_for("login"))

    transactions = get_transactions(account_no)

    receipt = session.pop("receipt", None)

    return render_template(
        "dashboard.html",
        balance=account["balance"],
        transactions=transactions,
        account_no=account_no,
        account_name=account["name"],
        receipt=receipt
    )


# Banking transactions
@app.route("/transaction", methods=["POST"])
def transaction():

    if "account_no" not in session:
        return redirect(url_for("login"))

    action = request.form.get(
        "action", ""
    ).upper()

    amount = request.form.get(
        "amount", ""
    ).strip()

    receiver_account = request.form.get(
        "receiver_account", ""
    ).strip()

    result = perform_transaction(
        session["account_no"],
        action,
        amount,
        receiver_account
    )

    if result["status"] == "SUCCESS":

        session["receipt"] = result.get("receipt")

        flash(
            result["message"],
            "success"
        )

    else:

        flash(
            result["message"],
            "error"
        )

    return redirect(url_for("dashboard"))


# Logout
@app.route("/logout", methods=["GET", "POST"])
def logout():

    session.clear()

    flash(
        "You have logged out successfully.",
        "success"
    )

    return redirect(url_for("login"))


# Run application
if __name__ == "__main__":

    app.run(
        host="127.0.0.1",
        port=5000,
        debug=False
    )
