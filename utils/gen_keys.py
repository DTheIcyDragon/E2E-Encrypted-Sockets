from Crypto.PublicKey import RSA
from typing import Literal

def gen_key_pair(length: Literal[1024, 2048, 3072] = 2048) -> tuple[bytes, bytes]:
    """
    Generates a key pair and returns the private and public keys.
    :param length: the length of the key pair in bits
    :return: (private_key, public_key)
    """
    if length == 1024:
        print("1024 bits is considered unsafe")
    key = RSA.generate(2048)
    private_key = key.export_key()    
    public_key = key.publickey().export_key()
    return private_key, public_key


if __name__ == '__main__':
    private_key, public_key = gen_key_pair()
    with open("../example/public.pem", "wb") as f:
        f.write(public_key)
    with open("../example/private.pem", "wb") as f:
        f.write(private_key)
