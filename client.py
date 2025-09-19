import socket
import threading
import os
import random
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad

# made global vars to store the exchange socket and the connection role
current_exchange_socket = None
socket_lock = threading.Lock()
connection_role = None  # "initiator" or "responder"

def diffie_hellman_exchange(sock, initiator):
    # Performs Diffie–Hellman key exchange over the given socket. Reads parameters from environment variables P (prime) and Q (generator).
    try:
        p = int(os.environ["P"])
        g = int(os.environ["Q"])
    except KeyError:
        print("Environment variables P and Q must be set for Diffie–Hellman key exchange.")
        return None

    # Generate a private secret in the range [2, p-2]
    private = random.randint(2, p - 2)
    my_public = pow(g, private, p)

    if initiator:
        # Initiator sends his public value first.
        sock.sendall(str(my_public).encode())
        print(f"[Send]: {my_public}")
        other_public = int(sock.recv(1024).decode())
        print(f"[Received]: {other_public}")
    else:
        # receiver then sends his public value
        other_public = int(sock.recv(1024).decode())
        print(f"[Received]: {other_public}")
        sock.sendall(str(my_public).encode())
        print(f"[Send]: {my_public}")
    # now, compute the shared secret
    shared_secret = pow(other_public, private, p)
    print(f"[Shared Secret]: {shared_secret}")

    # Initialize random generator with the shared secret as seed and generate a 128-bit key
    random.seed(shared_secret)
    key_int = random.getrandbits(128)
    # hexadecimal format
    key_bytes = key_int.to_bytes(16, byteorder='big')
    print(f"[Encryption Key]: {key_bytes.hex()}")
    return key_bytes

def encrypt_message(key, message):
    """Encrypt message using AES-CBC with a random IV"""
    iv = os.urandom(16)
    cipher = AES.new(key, AES.MODE_CBC, iv)
    padded_message = pad(message.encode(), AES.block_size)
    ciphertext = cipher.encrypt(padded_message)
    return iv + ciphertext

def decrypt_message(key, data):
    """Decrypt message using AES-CBC"""
    iv = data[:16]
    ciphertext = data[16:]
    cipher = AES.new(key, AES.MODE_CBC, iv)
    try:
        padded_plaintext = cipher.decrypt(ciphertext)
        return unpad(padded_plaintext, AES.block_size).decode()
    except ValueError as e:
        print(f"Decryption error: {e}")
        return None

def handle_chat(sock, key):
    """
    Handles the encrypted chat session.
    The chat session ends when either side sends "EOM" (case-insensitive).
    This function uses two threads: one for sending and one for receiving.
    """
    def receive_messages():
        while True:
            try:
                data = sock.recv(1024)
                if not data:
                    break
                plain = decrypt_message(key, data)
                if plain:
                    print(f"\n[Cipher]: {data[16:].hex()}")
                    print(f"[Plain]: {plain}")
                    # Compare case-insensitively and ignore extra whitespace.
                    if plain.strip().upper() == "EOM":
                        print("\nChat session ended by peer.\n Press anything and then Enter to continue")
                        # Shutdown the socket to unblock the sending thread.
                        try:
                            sock.shutdown(socket.SHUT_RDWR)
                        except Exception:
                            pass
                        break
                    print("Enter message: ", end='', flush=True)
            except Exception as e:
                # If an error occurs (or socket is closed), exit the loop.
                break

    def send_messages():
        while True:
            message = input("Enter message: ")
            try:
                encrypted = encrypt_message(key, message)
                sock.sendall(encrypted)
                print(f"[Cipher]: {encrypted[16:].hex()}")
                print(f"[Plain]: {message}")
            except Exception as e:
                print(f"Send error: {e}")
                break

            # If the user enters EOM (case-insensitive), then close the connection.
            if message.strip().upper() == "EOM":
                try:
                    sock.shutdown(socket.SHUT_RDWR)
                except Exception:
                    pass
                break

    # Start threads for sending and receiving.
    receive_thread = threading.Thread(target=receive_messages, daemon=True)
    send_thread = threading.Thread(target=send_messages, daemon=True)

    receive_thread.start()
    send_thread.start()

    # Wait for the sending thread to complete.
    send_thread.join()
    # Ensure the socket is closed.
    try:
        sock.close()
    except Exception:
        pass
    # Wait for the receiving thread to finish.
    receive_thread.join()
    print("Chat session ended. Returning to command loop.")

def key_exchange_session(sock, initiator):
    # to perform the Diffie–Hellman key exchange.
    key = diffie_hellman_exchange(sock, initiator)
    if key is None:
        print("Key exchange failed.")
        return

    print("\nStarting encrypted chat...")
    handle_chat(sock, key)
    try:
        sock.close()
    except Exception:
        pass

def connect_to_peer(peer_ip, peer_port):
    """
    Connects to the peer at the specified IP address and port.
    """
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.connect((peer_ip, int(peer_port)))
        return s
    except Exception as e:
        print(f"Could not connect to peer at {peer_ip}:{peer_port}. Error: {e}")
        return None

def handle_incoming_requests(listen_socket):
    # accept connection if not involved in any chattign
    global current_exchange_socket, connection_role
    while True:
        try:
            peer_socket, addr = listen_socket.accept()
            with socket_lock:
                if current_exchange_socket is None:
                    print(f"\nIncoming connection from {addr[0]}:{addr[1]}.\n Press anything and Enter to continue")
                    connection_role = "responder"
                    current_exchange_socket = peer_socket
                else:
                    peer_socket.send(b"BUSY")
                    peer_socket.close()
        except Exception:
            break

def client_program():
    global current_exchange_socket, connection_role

    # Prompt for server IP and port.
    server_ip = input("Enter server IP address: ").strip()
    try:
        server_port = int(input("Enter server port (default 5001): ") or 5001)
    except ValueError:
        print("Invalid port. Using default port 5001.")
        server_port = 5001

    server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        server_socket.connect((server_ip, server_port))
    except Exception as e:
        print("Unable to connect to the server. Make sure the server is running and accessible.")
        print("Error:", e)
        return

    # input username.
    prompt = server_socket.recv(1024).decode()
    username = input(prompt).strip()
    server_socket.send(username.encode())

    # Create a listening socket for incoming P2P connections.
    listen_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        listen_socket.bind(("0.0.0.0", 0))
    except Exception as e:
        print("Error binding local listen socket:", e)
        return
    listen_socket.listen(5)
    listening_port = listen_socket.getsockname()[1]

    # Exchange listening port with the server.
    prompt = server_socket.recv(1024).decode()
    print(prompt, end="")
    server_socket.send(str(listening_port).encode())

    confirmation = server_socket.recv(1024).decode()
    print(confirmation)

    # start background thread to accept incoming P2P connections.
    threading.Thread(target=handle_incoming_requests, args=(listen_socket,), daemon=True).start()

    # Main command loop.
    while True:
        with socket_lock:
            if current_exchange_socket is not None:
                print("\nStarting key exchange session...")
                initiator = (connection_role == "initiator")
                key_exchange_session(current_exchange_socket, initiator)
                current_exchange_socket = None

        print("\nCommands: LIST, CONNECT <username>, EXIT")
        command_input = input("Enter command: ").strip()
        if not command_input:
            continue

        parts = command_input.split(maxsplit=1)
        cmd = parts[0].upper()
        rest = parts[1] if len(parts) > 1 else ""

        if cmd == "CONNECT":
            if not rest:
                print("Usage: CONNECT <username>")
                continue

            target_user = rest.strip()
            if target_user == username:
                print("You cannot connect to yourself.")
                continue

            server_socket.send(f"CONNECT {target_user}".encode())
            response = server_socket.recv(1024).decode()
            if response.upper().startswith("USER NOT FOUND"):
                print(response)
            else:
                try:
                    peer_ip, peer_port = response.split()
                    print(f"Connecting to {peer_ip}:{peer_port}...")
                    s = connect_to_peer(peer_ip, peer_port)
                    if s is not None:
                        with socket_lock:
                            current_exchange_socket = s
                            connection_role = "initiator"
                except Exception as e:
                    print("Error parsing peer details:", e)
        elif cmd == "LIST":
            server_socket.send(b"LIST")
            print(server_socket.recv(4096).decode())
        elif cmd == "EXIT":
            server_socket.send(b"EXIT")
            break
        else:
            print("Invalid command")

    server_socket.close()
    listen_socket.close()

if __name__ == "__main__":
    client_program()

