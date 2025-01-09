from Crypto.PublicKey import RSA
from Crypto.Random import get_random_bytes
from Crypto.Cipher import AES, PKCS1_OAEP

def encrypt(public_key: RSA.RsaKey, data: str | bytes) -> bytes:
    """Verschlüsselt Daten mit RSA und AES."""
    session_key = get_random_bytes(16)
    cipher_rsa = PKCS1_OAEP.new(public_key)
    enc_session_key = cipher_rsa.encrypt(session_key)
    cipher_aes = AES.new(session_key, AES.MODE_EAX)
    ciphertext, tag = cipher_aes.encrypt_and_digest(data.encode("utf-8") if isinstance(data, str) else data)
    msg = enc_session_key + cipher_aes.nonce + tag + ciphertext
    return msg

def decrypt(private_key: RSA.RsaKey, msg: bytes) -> str:
    """Decrypts data with the private key."""
    private_key_size = private_key.size_in_bytes()
    enc_session_key = msg[0:private_key_size]
    nonce = msg[private_key_size:private_key_size + 16]
    tag = msg[private_key_size + 16:private_key_size + 32]
    ciphertext = msg[private_key_size + 32:]
    cipher_rsa = PKCS1_OAEP.new(private_key)
    session_key = cipher_rsa.decrypt(enc_session_key)
    cipher_aes = AES.new(session_key, AES.MODE_EAX, nonce)
    data = cipher_aes.decrypt_and_verify(ciphertext, tag)
    return data.decode("utf-8")
