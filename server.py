import socket
import threading

# Dictionary to store client details: {username: (IP, listening_port)}
clients = {}

def handle_client(client_socket, address):
    global clients
    username = ""
    try:
        # Ask for username.
        client_socket.send(b"Enter your username: ")
        username = client_socket.recv(1024).decode().strip()
        
        if username in clients:
            client_socket.send(b"Username already taken. Disconnecting.")
            client_socket.close()
            return

        # Ask for the listening port from the client.
        client_socket.send(b"Enter your listening port: ")
        listen_port = client_socket.recv(1024).decode().strip()
        if not listen_port.isdigit():
            client_socket.send(b"Invalid port provided. Disconnecting.")
            client_socket.close()
            return

        # Save the client details using the IP from the accepted connection and the port provided by client.
        clients[username] = (address[0], int(listen_port))
        client_socket.send(b"Registered successfully!\n")

        # Process further commands from this client.
        while True:
            command = client_socket.recv(1024).decode().strip()
            if not command:
                break

            if command == "LIST":
                # Create a list of connected users.
                user_list = "\n".join([f"{user} - {ip}:{port}" for user, (ip, port) in clients.items()])
                client_socket.send(user_list.encode() if user_list else b"No users connected.\n")
            elif command.startswith("CONNECT"):
                parts = command.split()
                if len(parts) != 2:
                    client_socket.send(b"Usage: CONNECT <username>\n")
                    continue

                _, target_user = parts
                if target_user in clients:
                    ip, port = clients[target_user]
                    client_socket.send(f"{ip} {port}".encode())
                else:
                    client_socket.send(b"User not found.\n")
            elif command == "EXIT":
                break
            else:
                client_socket.send(b"Invalid command.\n")
    except Exception as e:
        print(f"Error with client {address}: {e}")
    finally:
        # Remove the client from the list if registered.
        if username in clients:
            del clients[username]
        client_socket.close()

def start_server():
    server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        # Bind to all interfaces on port 5001.
        server_socket.bind(("0.0.0.0", 5001))
    except Exception as e:
        print(f"Error binding server socket: {e}")
        return
    server_socket.listen(5)
    print("Server listening on port 5001...")

    while True:
        try:
            client_socket, addr = server_socket.accept()
            threading.Thread(target=handle_client, args=(client_socket, addr), daemon=True).start()
        except Exception as e:
            print("Error accepting connection:", e)

if __name__ == "__main__":
    start_server()

