import socket
import threading

from colorama import Fore
from random import choice, randint
from Crypto.PublicKey import RSA
from utils.gen_keys import gen_key_pair
from utils.security import encrypt, decrypt
from utils.logger import CustomLogger

# Server-Konfiguration
HOST = '127.0.0.1'
PORT = 8000
log = CustomLogger(name="Server")

SELF_PRIVATE_KEY, SERVER_PUBLIC_KEY = gen_key_pair()
SELF_PRIVATE_KEY = RSA.import_key(SELF_PRIVATE_KEY)
# Liste verbundener Clients
clients = {  # client: {name, color, pub_key}
    
}

def recv_all(conn: socket.socket, length: int) -> bytes:
    """Empfängt alle Daten eines bestimmten Lengths."""
    data = b""
    while len(data) < length:
        chunk = conn.recv(min(128, length - len(data)))
        if not chunk:
            log.error("Verbindung unerwartet unterbrochen.")
            raise ConnectionError("Verbindung unerwartet unterbrochen.")
        data += chunk
    return data

def broadcast(message: bytes, sender_socket: socket.socket):
    """Sende eine Nachricht an alle verbundenen Clients außer dem Sender."""
    message_content = message
    for client in clients.keys():
        if client != sender_socket:
            try:
                message = (
                    f"{clients[sender_socket]['color']}"
                    f"{clients[sender_socket]['name']}: "
                    f"{message_content.decode('utf-8')}"
                    f"{Fore.RESET}"
                           ).encode('utf-8')
                message = encrypt(clients[client]['pub_key'], message)
                header = f"MSGL:{str(len(message)).zfill(7)}".encode('utf-8')
                client.send(header)
                client.sendall(message)
            except:
                clients.pop(client)

def server_broadcast(message: str):
    """Sende eine Nachricht vom Server an alle verbundenen Clients."""
    for client in clients.keys():
        try:
            formatted_message = (
                f"{Fore.RED}Server: {message}{Fore.RESET}".encode('utf-8')
            )
            encrypted_message = encrypt(clients[client]['pub_key'], formatted_message)
            header = f"MSGL:{str(len(encrypted_message)).zfill(7)}".encode('utf-8')
            client.send(header)
            client.sendall(encrypted_message)
        except:
            clients.pop(client)

def server_whisper(client_socket: socket.socket, message: str):
    try:
        formatted_message = (
            f"{Fore.RED}Server: {message}{Fore.RESET}".encode('utf-8')
        )
        encrypted_message = encrypt(clients[client_socket]['pub_key'], formatted_message)
        header = f"MSGL:{str(len(encrypted_message)).zfill(7)}".encode('utf-8')
        client_socket.send(header)
        client_socket.sendall(encrypted_message)
    except:
        clients.pop(client_socket)

def handle_client(client_socket: socket.socket):
    """Bearbeite Nachrichten von einem Client."""
    while True:
        try:
            header = recv_all(client_socket, 12)
            if not header.startswith(b"MSGL:"):
                log.error(f"Ungültiger Header erhalten: {header!r}")
                raise ValueError("Ungültiger Header erhalten.")
            msg_len = int(header[5:].decode("utf-8"))
            full_enc_msg = recv_all(client_socket, msg_len)
            full_msg = decrypt(SELF_PRIVATE_KEY, full_enc_msg).encode('utf-8')
            broadcast(full_msg, client_socket)
        except:
            try:
                server_broadcast(f"{clients[client_socket]['color']}{clients[client_socket]['name']}{Fore.RED} left the chat!{Fore.RESET}")
            except:
                pass
            clients.pop(client_socket)
            break

    client_socket.close()

def start_server():
    """Starte den Server."""
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.bind((HOST, PORT))
    server.listen()
    log.info(f"Server läuft auf {HOST}:{PORT}")
    while True:
        client_socket, client_address = server.accept()
        client_socket.send(f"MSGL:0000025".encode('utf-8'))
        client_socket.sendall(b"-----GIVE PUBLIC KEY-----")
        header = recv_all(client_socket, 12)
        if not header.startswith(b"MSGL:"):
            log.error(f"Ungültiger Header erhalten: {header!r}")
            raise ValueError("Ungültiger Header erhalten.")
        public_key = recv_all(client_socket, int(header[5:].decode("utf-8")))
        client_socket.send(f"MSGL:{str(len(SERVER_PUBLIC_KEY)).zfill(7)}".encode('utf-8'))
        client_socket.sendall(SERVER_PUBLIC_KEY)
        clients[client_socket] = {
            'name': f'Anonymous#{randint(1000, 9999)}', 
            'color': choice([Fore.GREEN, Fore.BLUE, Fore.YELLOW, Fore.MAGENTA, Fore.CYAN]),
            'pub_key': RSA.import_key(public_key)
        }
        server_broadcast(f"{clients[client_socket]['color']}"
                         f"{clients[client_socket]['name']}"
                         f"{Fore.RED} joined the chat!\n"
                         f"Now here are {len(clients)} participants.")
        threading.Thread(target=handle_client, args=(client_socket,)).start()

if __name__ == "__main__":
    try:
        start_server()
    except Exception as e:
        raise e
