"""
crypto.py — Cryptographic Operations
======================================
Purpose : SHA-256 hashing, AES-256-CBC encryption/decryption,
          RSA-2048 key management, signing and verification.

Steps covered:
  Step 3  — SHA-256 hash generation
  Step 4  — AES-256-CBC encryption of hash (DB confidentiality)
  Step 5  — RSA-2048 digital signature (authentication)
  Step 8  — SHA-256 re-computation during verification
  Step 9  — AES decryption of stored hash
  Step 10 — RSA signature verification
"""

import os, hashlib, base64, secrets, logging
from Crypto.PublicKey  import RSA
from Crypto.Signature  import pkcs1_15
from Crypto.Hash       import SHA256
from Crypto.Cipher     import AES
from Crypto.Util.Padding import pad, unpad

log = logging.getLogger(__name__)

KEYS_DIR = 'keys'


# ══════════════════════════════════════════════════════════════
# KEY MANAGEMENT
# ══════════════════════════════════════════════════════════════

def get_rsa_keys():
    """
    Load or generate RSA-2048 key pair.
    Keys are stored in keys/private.pem and keys/public.pem.
    Generated once — reused on every subsequent call.
    """
    priv_p = os.path.join(KEYS_DIR, 'private.pem')
    pub_p  = os.path.join(KEYS_DIR, 'public.pem')
    if not os.path.exists(priv_p):
        key = RSA.generate(2048)
        open(priv_p, 'wb').write(key.export_key())
        open(pub_p,  'wb').write(key.publickey().export_key())
        log.info("RSA-2048 key pair generated")
    return (RSA.import_key(open(priv_p, 'rb').read()),
            RSA.import_key(open(pub_p,  'rb').read()))


def get_aes_key():
    """
    Load or generate AES-256 key (32 bytes).
    Stored in keys/aes.key — generated once.
    """
    p = os.path.join(KEYS_DIR, 'aes.key')
    if not os.path.exists(p):
        open(p, 'wb').write(secrets.token_bytes(32))
        log.info("AES-256 key generated")
    return open(p, 'rb').read()


# ══════════════════════════════════════════════════════════════
# STEP 3 / STEP 8 — SHA-256 HASHING
# ══════════════════════════════════════════════════════════════

def sha256_file(path):
    """
    Compute SHA-256 hash of a file.
    Reads in 8 KB chunks — works for any file size.
    Returns 64-character hex string.
    """
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(8192), b''):
            h.update(chunk)
    return h.hexdigest()


# ══════════════════════════════════════════════════════════════
# STEP 4 — AES-256-CBC ENCRYPTION
# STEP 9 — AES-256-CBC DECRYPTION
# ══════════════════════════════════════════════════════════════

def aes_encrypt(plain_text):
    """
    Encrypt a string using AES-256-CBC.
    A unique random 16-byte IV is generated per encryption
    and prepended to the ciphertext before base64 encoding.
    This prevents IV reuse attacks.
    """
    key    = get_aes_key()
    iv     = secrets.token_bytes(16)        # unique IV each time
    cipher = AES.new(key, AES.MODE_CBC, iv)
    enc    = cipher.encrypt(pad(plain_text.encode(), AES.block_size))
    return base64.b64encode(iv + enc).decode()


def aes_decrypt(cipher_text):
    """
    Decrypt an AES-256-CBC encrypted string.
    Extracts the IV from the first 16 bytes of the decoded payload.
    """
    key        = get_aes_key()
    raw        = base64.b64decode(cipher_text)
    iv, enc    = raw[:16], raw[16:]
    cipher     = AES.new(key, AES.MODE_CBC, iv)
    return unpad(cipher.decrypt(enc), AES.block_size).decode()


# ══════════════════════════════════════════════════════════════
# STEP 5 — RSA-2048 DIGITAL SIGNATURE
# STEP 10 — RSA SIGNATURE VERIFICATION
# ══════════════════════════════════════════════════════════════

def rsa_sign(raw_hash, private_key):
    """
    Sign the raw SHA-256 hex string using RSA-2048 PKCS#1 v1.5.
    We sign the RAW hash directly — standard PKI practice.
    (Signing the AES output would be non-standard and AES-dependent.)
    Returns base64-encoded signature.
    """
    h   = SHA256.new(raw_hash.encode())
    sig = pkcs1_15.new(private_key).sign(h)
    return base64.b64encode(sig).decode()


def rsa_verify(raw_hash, sig_b64, public_key):
    """
    Verify an RSA-2048 signature against a raw SHA-256 hash.
    Returns True if valid, False if invalid or tampered.
    """
    try:
        h = SHA256.new(raw_hash.encode())
        pkcs1_15.new(public_key).verify(h, base64.b64decode(sig_b64))
        return True
    except Exception:
        return False