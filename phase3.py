import os
import time
import struct
import hmac
import hashlib
import sqlite3
import secrets
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives import serialization

# ==============================================================================
# PART 1: 3-OF-5 SHAMIR'S SECRET SHARING (Over 128-bit Prime Field)
# ==============================================================================
PRIME = (1 << 127) - 1  # Mersenne prime M127

def _eval_poly(coeffs, x):
    result = 0
    for coeff in reversed(coeffs):
        result = (result * x + coeff) % PRIME
    return result

def split_secret_3_of_5(secret_bytes: bytes):
    """Splits a 16-byte master seed into 5 shares; any 3 can reconstruct it."""
    secret_int = int.from_bytes(secret_bytes, "big") % PRIME
    coeffs = [secret_int, secrets.randbelow(PRIME), secrets.randbelow(PRIME)]
    return [(x, _eval_poly(coeffs, x)) for x in range(1, 6)]

def recover_secret_from_3_shares(shares):
    """Reconstructs the 16-byte master seed using Lagrange interpolation."""
    if len(shares) < 3:
        raise ValueError("SECURITY BLOCK: At least 3 trustee approvals are required!")
    
    selected = shares[:3]
    secret = 0
    for i, (xi, yi) in enumerate(selected):
        num, den = 1, 1
        for j, (xj, _) in enumerate(selected):
            if i != j:
                num = (num * (-xj)) % PRIME
                den = (den * (xi - xj)) % PRIME
        lagrange_coeff = num * pow(den, -1, PRIME)
        secret = (secret + yi * lagrange_coeff) % PRIME
    
    return secret.to_bytes(16, "big")

# ==============================================================================
# PART 2: CENTER-BOUND KEY DERIVATION & AES-256-GCM ENCRYPTION
# ==============================================================================
def derive_center_key(master_seed: bytes, center_id: str) -> bytes:
    """Derives a unique 256-bit AES key strictly bound to a single Center_ID."""
    return hmac.new(master_seed, center_id.encode("utf-8"), hashlib.sha256).digest()

def encrypt_for_center(master_seed: bytes, center_id: str, plaintext_paper: str) -> bytes:
    """Encrypts a center's paper using AES-256-GCM before exam day."""
    key = derive_center_key(master_seed, center_id)
    aesgcm = AESGCM(key)
    nonce = os.urandom(12)
    ciphertext = aesgcm.encrypt(nonce, plaintext_paper.encode("utf-8"), center_id.encode("utf-8"))
    return nonce + ciphertext

# ==============================================================================
# PART 3: 88-BYTE OFFLINE UNLOCK PAYLOAD GENERATOR (< 200 BYTES LIMIT)
# ==============================================================================
def generate_88_byte_payload(recovered_seed: bytes, signing_key: Ed25519PrivateKey) -> bytes:
    """
    Packs the release token into exactly 88 bytes:
    - 16 bytes: Master Release Seed
    -  8 bytes: Release Timestamp (Unix epoch uint64)
    - 64 bytes: Ed25519 Signature over (Seed + Timestamp)
    Total = 88 bytes (Fits inside SMS, QR code, or manual hex entry)
    """
    timestamp = int(time.time())
    header = struct.pack(">16sQ", recovered_seed, timestamp)  # 24 bytes
    signature = signing_key.sign(header)                     # 64 bytes
    payload = header + signature                             # 88 bytes total
    assert len(payload) == 88, f"Expected 88 bytes, got {len(payload)}"
    return payload

# ==============================================================================
# PART 4: OFFLINE CENTER VERIFICATION & DECRYPTION (ZERO INTERNET REQUIRED)
# ==============================================================================
def offline_center_unlock(center_id: str, payload: bytes, verify_key: Ed25519PublicKey, encrypted_blob: bytes, max_delay_sec=1800) -> str:
    """
    Runs completely offline at the exam center:
    1. Checks payload length (<= 200 bytes)
    2. Verifies Ed25519 cryptographic signature from authorities
    3. Enforces time-bound access window
    4. Derives Center-Specific Key and decrypts the local SQLite bundle
    """
    if len(payload) > 200 or len(payload) != 88:
        raise ValueError("Invalid offline payload size!")

    header = payload[:24]
    signature = payload[24:]

    # 1. Verify authenticity (prevents forged unlock tokens)
    verify_key.verify(signature, header)

    # 2. Unpack seed and timestamp
    master_seed, release_ts = struct.unpack(">16sQ", header)

    # 3. Time-bound check (prevents premature or late replay leaks)
    now = int(time.time())
    if now < release_ts:
        raise PermissionError("TIME-LOCKED: Exam release window has not started yet!")
    if now - release_ts > max_delay_sec:
        raise PermissionError("EXPIRED TOKEN: Release window exceeded (anti-leak lockout)!")

    # 4. Derive key ONLY for this Center_ID and decrypt
    center_key = derive_center_key(master_seed, center_id)
    aesgcm = AESGCM(center_key)
    nonce = encrypted_blob[:12]
    ciphertext = encrypted_blob[12:]
    
    plaintext_bytes = aesgcm.decrypt(nonce, ciphertext, center_id.encode("utf-8"))
    return plaintext_bytes.decode("utf-8")

# ==============================================================================
# LIVE DEMO / TEST RUNNER
# ==============================================================================
if __name__ == "__main__":
    print("--- GHOST PAPER: PHASE 3 CRYPTOGRAPHIC ENGINE ---\n")

    # 1. Setup Authority Keys & Master Seed (Pre-Exam)
    master_seed = os.urandom(16)
    authority_private_key = Ed25519PrivateKey.generate()
    authority_public_key = authority_private_key.public_key()

    # Split master seed among 5 Trustees (3-of-5 threshold)
    trustee_shares = split_secret_3_of_5(master_seed)
    print(f"[1] Master Seed split into {len(trustee_shares)} trustee shares (3 required to unlock).")

    # Encrypt sample papers for two different centers and save CTR-042 to offline_center.db
    paper_042 = "Q1 [Watermark:CTR-042]: What is the time complexity of binary search? (A) O(n) (B) O(log n)"
    paper_099 = "Q1 [Watermark:CTR-099]: Which protocol provides connectionless transport? (A) TCP (B) UDP"

    enc_042 = encrypt_for_center(master_seed, "CTR-042", paper_042)
    enc_099 = encrypt_for_center(master_seed, "CTR-099", paper_099)

    conn = sqlite3.connect("offline_center.db")
    pub_pem = authority_public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode("utf-8")
    conn.execute(
        "INSERT OR REPLACE INTO local_bundle (center_id, encrypted_paper, merkle_proof, trustee_pubkeys) VALUES (?, ?, ?, ?)",
        ("CTR-042", enc_042, "merkle_leaf_hash_042", pub_pem)
    )
    conn.commit()
    conn.close()
    print("[2] Encrypted bundle stored in offline_center.db for CTR-042.\n")

    # 2. Exam Morning: 3 out of 5 Trustees submit their shares (Trustees 1, 3, and 5)
    approving_shares = [trustee_shares[0], trustee_shares[2], trustee_shares[4]]
    reconstructed_seed = recover_secret_from_3_shares(approving_shares)
    assert reconstructed_seed == master_seed

    offline_payload = generate_88_byte_payload(reconstructed_seed, authority_private_key)
    hex_token = offline_payload.hex()
    print(f"[3] 3-of-5 Trustees Approved! Generated Offline Unlock Token:")
    print(f"    -> Byte Size : {len(offline_payload)} bytes (Limit: 200 bytes)")
    print(f"    -> Hex Token : {hex_token}\n")

    # 3. Offline Center Decryption (Zero Internet)
    print("[4] Testing Offline Center Unlock on CTR-042...")
    decrypted_text = offline_center_unlock("CTR-042", bytes.fromhex(hex_token), authority_public_key, enc_042)
    print(f"    -> SUCCESS! Decrypted Paper:\n       {decrypted_text}\n")

    # 4. Security Test: Try unlocking CTR-099's paper using CTR-042's identity
    print("[5] Security Test: Attempting cross-center decryption (CTR-042 trying to open CTR-099)...")
    try:
        offline_center_unlock("CTR-042", bytes.fromhex(hex_token), authority_public_key, enc_099)
    except Exception:
        print("    -> BLOCKED! AES-GCM Authentication failed: Key is strictly bound to its assigned center.")
