from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad
import secrets

KEY_SIZE_BYTES = 32  
BLOCK_SIZE = AES.block_size 

def encrypt(plaintext: bytes, key: bytes) -> bytes:
    if len(key) != KEY_SIZE_BYTES:
        raise ValueError("Kunci harus 32 byte (256-bit)")
    iv = secrets.token_bytes(BLOCK_SIZE) #16 byte angka acak yang dibuat baru setiap kali mengunci
    cipher = AES.new(key, AES.MODE_CBC, iv)
    ciphertext = cipher.encrypt(pad(plaintext, BLOCK_SIZE)) #panjang data dibuat kelipatan 16 lalu dienkripsi
    return iv + ciphertext 


def decrypt(ciphertext: bytes, key: bytes) -> bytes:
    iv, actual_ciphertext = ciphertext[:BLOCK_SIZE], ciphertext[BLOCK_SIZE:]
    cipher = AES.new(key, AES.MODE_CBC, iv)
    return unpad(cipher.decrypt(actual_ciphertext), BLOCK_SIZE)