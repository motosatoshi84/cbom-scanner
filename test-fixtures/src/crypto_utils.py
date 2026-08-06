from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.asymmetric import rsa
import hashlib

def encrypt(key, iv, data):
    cipher = Cipher(algorithms.AES(key), modes.GCM(iv))
    return cipher.encryptor().update(data)

def gen_rsa_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)

def sha256_hash(data):
    return hashlib.sha256(data).hexdigest()
