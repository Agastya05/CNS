🧪 LAB 1A – Caesar Cipher
def caesar(text, shift):
    result = ""
    for c in text:
        if c.isalpha():
            base = 65 if c.isupper() else 97
            result += chr((ord(c) - base + shift) % 26 + base)
        else:
            result += c
    return result

msg = input("Enter message: ")
shift = int(input("Enter shift value: "))

enc = caesar(msg, shift)
dec = caesar(enc, -shift)

print("\nEncrypted Text:", enc)
print("Decrypted Text:", dec)











🧪 LAB 1B – Monoalphabetic Cipher
import string

plain = string.ascii_uppercase
key = "QWERTYUIOPASDFGHJKLZXCVBNM"

msg = input("Enter message (A–Z): ").upper()

enc = "".join(key[plain.index(c)] if c in plain else c for c in msg)
dec = "".join(plain[key.index(c)] if c in key else c for c in enc)

print("\nEncrypted Text:", enc)
print("Decrypted Text:", dec)







🧪 LAB 1C – Vigenère Cipher
def vigenere_encrypt(text, key):
    text, key = text.upper(), key.upper()
    return "".join(chr((ord(text[i]) + ord(key[i % len(key)]) - 2*65) % 26 + 65)
                   for i in range(len(text)))

def vigenere_decrypt(text, key):
    text, key = text.upper(), key.upper()
    return "".join(chr((ord(text[i]) - ord(key[i % len(key)]) + 26) % 26 + 65)
                   for i in range(len(text)))

msg = input("Enter message: ").upper()
key = input("Enter key: ").upper()

enc = vigenere_encrypt(msg, key)
dec = vigenere_decrypt(enc, key)

print("\nEncrypted Text:", enc)
print("Decrypted Text:", dec)










🧪 LAB 1D – Transposition Cipher
# Rail Fence Cipher (Encrypt & Decrypt)

def encrypt(text, rails):
    fence = [[] for _ in range(rails)]
    rail, step = 0, 1
    for ch in text:
        fence[rail].append(ch)
        rail += step
        if rail == 0 or rail == rails - 1:
            step *= -1
    return ''.join(''.join(row) for row in fence)

def decrypt(cipher, rails):
    # determine pattern of indices
    pattern, rail, step = [0]*len(cipher), 0, 1
    for i in range(len(cipher)):
        pattern[i] = rail
        rail += step
        if rail == 0 or rail == rails - 1:
            step *= -1
    # assign letters back to pattern
    pos, res = 0, [''] * len(cipher)
    for r in range(rails):
        for i in range(len(cipher)):
            if pattern[i] == r:
                res[i] = cipher[pos]
                pos += 1
    return ''.join(res)

if __name__ == "__main__":
    choice = input("Encrypt (e) or Decrypt (d)? ").strip().lower()
    text = input("Enter text: ").replace(" ", "")
    rails = int(input("Enter number of rails: "))

    if choice == "e":
        print("Encrypted Text:", encrypt(text, rails))
    elif choice == "d":
        print("Decrypted Text:", decrypt(text, rails))
    else:
        print("Invalid choice.")









🧪 LAB 2A – DES Encryption & Decryption
from Cryptodome.Cipher import DES
from Cryptodome.Util.Padding import pad, unpad
from Cryptodome.Random import get_random_bytes
import base64

def get_key(k):
    kb = k.encode()
    if len(kb) < 8: kb = kb.ljust(8, b"\0")
    return kb[:8]

def encrypt(msg, key_str):
    key = get_key(key_str)
    iv = get_random_bytes(8)
    cipher = DES.new(key, DES.MODE_CBC, iv)
    ct = cipher.encrypt(pad(msg.encode(), 8))
    return base64.b64encode(iv + ct).decode()

def decrypt(b64data, key_str):
    raw = base64.b64decode(b64data)
    iv, ct = raw[:8], raw[8:]
    key = get_key(key_str)
    cipher = DES.new(key, DES.MODE_CBC, iv)
    return unpad(cipher.decrypt(ct), 8).decode()

if __name__ == "__main__":
    c = input("Encrypt (e) or Decrypt (d)? ").strip().lower()
    if c.startswith('e'):
        text = input("Enter plaintext: ")
        key = input("Enter key: ")
        print(encrypt(text, key))
    else:
        data = input("Enter Base64 ciphertext: ")
        key = input("Enter key: ")
        print(decrypt(data, key))







🧪 LAB 2B – AES Encryption & Decryption
# AES-256 (GCM, authenticated) with passphrase-based key
# Install first (use this exact package):  pip install pycryptodomex
# Imports use "Cryptodome.*" on purpose to avoid the common Crypto/pycrypto conflict.

import base64
from Cryptodome.Cipher import AES
from Cryptodome.Random import get_random_bytes
from Cryptodome.Protocol.KDF import PBKDF2
from Cryptodome.Hash import SHA256

SALT_LEN  = 16        # bytes
NONCE_LEN = 12        # bytes (GCM standard)
TAG_LEN   = 16        # bytes
ITER      = 200_000   # PBKDF2 iterations

def kdf(passphrase: str, salt: bytes, bits: int = 256) -> bytes:
    return PBKDF2(passphrase, salt, dkLen=bits // 8, count=ITER, hmac_hash_module=SHA256)

def encrypt(plaintext: str, passphrase: str) -> str:
    salt  = get_random_bytes(SALT_LEN)
    key   = kdf(passphrase, salt, 256)
    nonce = get_random_bytes(NONCE_LEN)
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    ct, tag = cipher.encrypt_and_digest(plaintext.encode("utf-8"))
    # Pack: salt || nonce || tag || ciphertext
    return base64.b64encode(salt + nonce + tag + ct).decode("utf-8")

def decrypt(b64data: str, passphrase: str) -> str:
    raw = base64.b64decode(b64data)
    salt  = raw[:SALT_LEN]
    nonce = raw[SALT_LEN:SALT_LEN+NONCE_LEN]
    tag   = raw[SALT_LEN+NONCE_LEN:SALT_LEN+NONCE_LEN+TAG_LEN]
    ct    = raw[SALT_LEN+NONCE_LEN+TAG_LEN:]
    key   = kdf(passphrase, salt, 256)
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    plaintext = cipher.decrypt_and_verify(ct, tag)
    return plaintext.decode("utf-8")

if __name__ == "__main__":
    choice = input("Encrypt (e) or Decrypt (d)? ").strip().lower()
    if choice.startswith("e"):
        msg = input("Enter plaintext: ")
        pw  = input("Enter passphrase: ")
        print("\nBase64(salt||nonce||tag||ciphertext):")
        print(encrypt(msg, pw))
    elif choice.startswith("d"):
        data = input("Paste Base64(salt||nonce||tag||ciphertext): ").strip()
        pw   = input("Enter passphrase: ")
        try:
            print("\nDecrypted plaintext:")
            print(decrypt(data, pw))
        except Exception as e:
            print("Decryption failed (wrong data or passphrase). Error:", e)
    else:
        print("Invalid choice. Use 'e' or 'd'.")










🧪 LAB 3 – RSA Key Generation, Encryption & Decryption
# Auto RSA Key Generation + Encryption + Decryption (no external libs)

def gcd(a, b):
    while b:
        a, b = b, a % b
    return a

def mod_inverse(e, phi):
    for d in range(2, phi):
        if (d * e) % phi == 1:
            return d
    return None

# Input primes and message
p = int(input("Enter prime p: "))
q = int(input("Enter prime q: "))
m = int(input("Enter plaintext number m (< p*q): "))

# Key generation
n = p * q
phi = (p - 1) * (q - 1)

# Auto-select e (smallest valid value)
e = 2
while e < phi:
    if gcd(e, phi) == 1:
        break
    e += 1

d = mod_inverse(e, phi)

# Encryption & Decryption
c = pow(m, e, n)
dec = pow(c, d, n)

# Display all values
print("\n=== RSA Key Details ===")
print(f"p = {p}")
print(f"q = {q}")
print(f"n = {n}")
print(f"φ(n) = {phi}")
print(f"e = {e}")
print(f"d (private) = {d}")

print("\n=== Encryption/Decryption ===")
print(f"Plaintext (m) = {m}")
print(f"Ciphertext (c) = {c}")
print(f"Decrypted (m) = {dec}")





🧪 LAB 4 – Diffie–Hellman Key Exchange
p = int(input("Enter prime number (p): "))
g = int(input("Enter base (g): "))
a = int(input("Enter private key of A: "))
b = int(input("Enter private key of B: "))

A = pow(g, a, p)
B = pow(g, b, p)

shared1 = pow(B, a, p)
shared2 = pow(A, b, p)

print("\nPublic Key of A:", A)
print("Public Key of B:", B)
print("Shared Secret (A):", shared1)
print("Shared Secret (B):", shared2)

















🧪 LAB 5 – Hash Functions (MD5, SHA-256)
import hashlib

text = input("Enter text: ")
result = hashlib.md5(text.encode()).hexdigest()
print("MD5 Hash:", result)







# SHA-256 Hash from Text
import hashlib

text = input("Enter text: ")
result = hashlib.sha256(text.encode()).hexdigest()
print("SHA-256 Hash:", result)









🧪 LAB 6 – Secure Communication Using OpenSSL (Linux Terminal)
openssl genrsa -out private.pem 1024
openssl rsa -in private.pem -pubout -out public.pem
echo "HELLO" > msg.txt
openssl rsautl -encrypt -pubin -inkey public.pem -in msg.txt -out enc.bin
openssl rsautl -decrypt -inkey private.pem -in enc.bin -out dec.txt
cat dec.txt



