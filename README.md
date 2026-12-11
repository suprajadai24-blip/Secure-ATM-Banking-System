
# Secure ATM Banking System

A Secure ATM Banking Transaction Simulator developed using Python, Flask, TCP Sockets and Fernet Encryption.

## Features

- Secure account login
- PIN verification using PBKDF2 hashing
- Balance enquiry
- Money deposit
- Money withdrawal
- Logout functionality
- Encrypted client-server communication

## Technologies Used

- Python
- Flask
- HTML
- CSS
- TCP Socket Programming
- Fernet Encryption
- GitHub

## Project Structure

Secure_ATM_Project/
- server.py
- app.py
- requirements.txt
- templates/
  - login.html
  - dashboard.html
- static/
  - style.css

## Installation

Install dependencies:

pip install -r requirements.txt

## Configuration

Set your Fernet key as an environment variable:

ATM_FERNET_KEY=your_private_key

Set a Flask secret key:

FLASK_SECRET_KEY=your_private_flask_key

## Running the Project

Start the TCP server:

python server.py

Start the Flask application in another terminal:

python app.py

Open your browser:

http://127.0.0.1:5000

## Demo Accounts

Account: 1001
PIN: 1234

Account: 1002
PIN: 5678

Account: 1003
PIN: 9999

## Disclaimer

This project is an educational banking simulator.
It does not connect to real bank accounts or process real money.
It is not intended for production banking use.
