
import socket
import json
import struct
from cryptography.fernet import Fernet

# ==========================================
# CLIENT CONFIGURATION
# ==========================================

HOST = "127.0.0.1"
PORT = 65432

SECRET_KEY = b"ulzdZ_ooypv6AeTO5-5bIVnscXa709cHV-Z6LgBStGY="
cipher = Fernet(SECRET_KEY)


# ==========================================
# RECEIVE EXACT NUMBER OF BYTES
# ==========================================

def receive_exact(sock, size):

    data = b""

    while len(data) < size:

        chunk = sock.recv(size - len(data))

        if not chunk:
            raise ConnectionError("Server disconnected.")

        data += chunk

    return data


# ==========================================
# SEND AND RECEIVE ENCRYPTED MESSAGES
# ==========================================

def send_request(sock, request):

    json_data = json.dumps(request).encode("utf-8")

    encrypted_data = cipher.encrypt(json_data)

    header = struct.pack("!I", len(encrypted_data))

    sock.sendall(header + encrypted_data)

    response_header = receive_exact(sock, 4)

    response_length = struct.unpack(
        "!I", response_header
    )[0]

    if response_length > 100000:
        raise ValueError("Invalid response size")

    encrypted_response = receive_exact(
        sock, response_length
    )

    decrypted_response = cipher.decrypt(
        encrypted_response
    )

    return json.loads(decrypted_response.decode("utf-8"))


# ==========================================
# ATM CLIENT APPLICATION
# ==========================================

def start_client():

    try:

        client = socket.socket(
            socket.AF_INET,
            socket.SOCK_STREAM
        )

        client.connect((HOST, PORT))

        print("=" * 50)
        print("       SECURE ATM BANKING SYSTEM")
        print("=" * 50)

        # USER LOGIN
        account_no = input("Enter Account Number: ")
        pin = input("Enter 4-digit PIN: ")

        response = send_request(
            client,
            {
                "action": "LOGIN",
                "account_no": account_no,
                "pin": pin
            }
        )

        print("\n" + response["message"])

        if response["status"] != "SUCCESS":
            client.close()
            return

        # ATM MENU
        while True:

            print("\n========== ATM MENU ==========")
            print("1. Balance Enquiry")
            print("2. Deposit Money")
            print("3. Withdraw Money")
            print("4. Logout")
            print("==============================")

            choice = input("Enter your choice: ")

            if choice == "1":

                request = {
                    "action": "BALANCE"
                }

            elif choice == "2":

                amount = input(
                    "Enter deposit amount: Rs. "
                )

                request = {
                    "action": "DEPOSIT",
                    "amount": amount
                }

            elif choice == "3":

                amount = input(
                    "Enter withdrawal amount: Rs. "
                )

                request = {
                    "action": "WITHDRAW",
                    "amount": amount
                }

            elif choice == "4":

                response = send_request(
                    client,
                    {"action": "EXIT"}
                )

                print("\n" + response["message"])
                break

            else:

                print("Invalid choice. Try again.")
                continue

            # SEND REQUEST TO SERVER
            response = send_request(client, request)

            print("\nSERVER RESPONSE")
            print("------------------------------")
            print("Status:", response["status"])
            print("Message:", response["message"])

            if "balance" in response:
                print(
                    "Updated Balance: Rs.",
                    response["balance"]
                )

        client.close()

    except ConnectionRefusedError:

        print("ERROR: Server is not running.")
        print("Please start server.py first.")

    except (ConnectionError, OSError) as error:

        print("Network error:", error)

    except Exception as error:

        print("Client error:", error)


if __name__ == "__main__":
    start_client()
