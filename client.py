import socket
import threading
from Crypto.PublicKey import RSA
from utils.gen_keys import gen_key_pair
from utils.security import encrypt, decrypt
from utils.logger import CustomLogger

# Server-Konfiguration
HOST = '127.0.0.1'
PORT = 8000
SELF_PRIVATE_KEY, SELF_PUBLIC_KEY = gen_key_pair()
SELF_PRIVATE_KEY = RSA.import_key(SELF_PRIVATE_KEY)
SERVER_PUBLIC_KEY: RSA.RsaKey | None = None
log = CustomLogger(name="Client")

def recv_all(conn: socket.socket, length: int) -> bytes:
    """Empfängt alle Daten eines bestimmten Lengths."""
    data = b""
    while len(data) < length:
        chunk = conn.recv(min(128, length - len(data)))
        if not chunk:
            log.critical("Verbindung unerwartet unterbrochen.")
            raise ConnectionError("Verbindung unerwartet unterbrochen.")
        data += chunk
    return data

def receive_messages(client_socket: socket.socket):
    """Empfange Nachrichten vom Server."""
    while True:
        try:
            header = recv_all(client_socket, 12)
            if not header.startswith(b"MSGL:"):
                log.critical(f"Ungültiger Header erhalten: {header!r}")
                raise ValueError("Ungültiger Header erhalten.")
            msg_len = int(header[5:].decode("utf-8"))
            full_msg = recv_all(client_socket, msg_len)

            if full_msg.startswith(b"-----GIVE PUBLIC KEY-----"):
                log.debug("Sent our public key")
                message = SELF_PUBLIC_KEY
                client_socket.send(f"MSGL:{str(len(message)).zfill(7)}".encode('utf-8'))
                client_socket.sendall(message)
            elif full_msg.startswith(b"-----BEGIN PUBLIC KEY-----"):
                log.debug("Received public server key")
                global SERVER_PUBLIC_KEY
                SERVER_PUBLIC_KEY = RSA.import_key(full_msg)

            else:
                print(decrypt(SELF_PRIVATE_KEY, full_msg))

        except Exception as e:
            log.error(f"Ein Fehler ist aufgetreten: {e}")
            raise e
            break

def start_client():
    """Verbinde mit dem Server und starte den Client."""
    client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    client.connect((HOST, PORT))
    log.info("Mit dem Server verbunden.")

    # Starte Thread zum Empfangen von Nachrichten
    threading.Thread(target=receive_messages, args=(client,)).start()

    while True:
        message = input("")
        if message.lower() == 'exit':
            client.close()
            break
        message = encrypt(SERVER_PUBLIC_KEY, message)
        client.send(f"MSGL:{str(len(message)).zfill(7)}".encode('utf-8'))
        client.sendall(message)

if __name__ == "__main__":
    start_client()
