import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import struct
import time
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

CENTRAL_DB = "central_exam.db"
OFFLINE_DB = "offline_center.db"
PRIME = (1 << 127) - 1  # Mersenne prime M127


# ==============================================================================
# 1. 3-OF-5 SHAMIR'S SECRET SHARING
# ==============================================================================
def _eval_poly(coeffs, x):
    result = 0
    for coeff in reversed(coeffs):
        result = (result * x + coeff) % PRIME
    return result


def split_secret_3_of_5(secret_bytes: bytes) -> list[tuple[int, int]]:
    secret_int = int.from_bytes(secret_bytes, "big") % PRIME
    coeffs = [secret_int, secrets.randbelow(PRIME), secrets.randbelow(PRIME)]
    return [(x, _eval_poly(coeffs, x)) for x in range(1, 6)]


def recover_secret_from_3_shares(shares: list[tuple[int, int]]) -> bytes:
    if len(shares) < 3:
        raise ValueError("SECURITY BLOCK: At least 3 distinct trustee shares required!")
    selected = shares[:3]
    secret = 0
    for i, (xi, yi) in enumerate(selected):
        num, den = 1, 1
        for j, (xj, _) in enumerate(selected):
            if i != j:
                num = (num * (-xj)) % PRIME
                den = (den * (xi - xj)) % PRIME
        secret = (secret + yi * num * pow(den, -1, PRIME)) % PRIME
    return secret.to_bytes(16, "big")


# ==============================================================================
# 2. HASH-CHAINED AUDIT LOGGER
# ==============================================================================
def log_audit(conn: sqlite3.Connection, stage: str, flag: str, details: str):
    row = conn.execute(
        "SELECT record_hash FROM audit_logs ORDER BY log_id DESC LIMIT 1"
    ).fetchone()
    prev_hash = row[0] if row else "GENESIS"
    record_hash = hashlib.sha256(
        f"{prev_hash}|{stage}|{flag}|{details}".encode("utf-8")
    ).hexdigest()
    conn.execute(
        "INSERT INTO audit_logs (stage, flag, details, prev_hash, record_hash) VALUES (?, ?, ?, ?, ?)",
        (stage, flag, details, prev_hash, record_hash),
    )
    conn.commit()


# ==============================================================================
# 3. 3-OF-5 TRUSTEE RELEASE GATE (Handles Retries, Out-of-Order & Time Window)
# ==============================================================================
class TrusteeReleaseGate:
    def __init__(self, master_seed: bytes, authority_priv: Ed25519PrivateKey):
        self.authority_priv = authority_priv
        self.trustees = {}
        shares = split_secret_3_of_5(master_seed)
        for tid in range(1, 6):
            priv = Ed25519PrivateKey.generate()
            self.trustees[tid] = {
                "priv": priv,
                "pub": priv.public_key(),
                "share": shares[tid - 1],
            }
        self.approvals: dict[int, tuple[int, int]] = {}

    def submit_approval(
        self, trustee_id: int, signature: bytes, release_tag: bytes, conn: sqlite3.Connection
    ) -> str:
        if trustee_id not in self.trustees:
            raise PermissionError(f"Unknown trustee_id={trustee_id}")
        # Verify trustee's Ed25519 signature over release_tag
        self.trustees[trustee_id]["pub"].verify(signature, release_tag)

        if trustee_id in self.approvals:
            log_audit(conn, "STAGE_4_GATE", "INFO", f"Deduplicated retry from Trustee {trustee_id}")
            return f"Duplicate approval from Trustee {trustee_id} ignored safely."

        self.approvals[trustee_id] = self.trustees[trustee_id]["share"]
        log_audit(conn, "STAGE_4_GATE", "GREEN", f"Accepted approval from Trustee {trustee_id}")
        return f"Approval accepted from Trustee {trustee_id} ({len(self.approvals)}/3 quorum)."

    def issue_offline_payload(
        self,
        center_id: str,
        variant_id: int,
        not_before: int,
        not_after: int,
        conn: sqlite3.Connection,
        now: int | None = None,
    ) -> bytes:
        now = int(time.time()) if now is None else now
        if len(self.approvals) < 3:
            raise PermissionError("QUORUM NOT MET: Need at least 3 distinct trustee approvals.")
        if now < not_before:
            raise PermissionError("TIME-LOCKED: Cannot issue/unlock before not_before.")

        recovered_seed = recover_secret_from_3_shares(list(self.approvals.values()))
        quorum_mask = 0
        for tid in self.approvals:
            quorum_mask |= 1 << (tid - 1)

        # Pack compact binary header (47 bytes) + Ed25519 signature (64 bytes) = 111 bytes (<= 200 B)
        header = struct.pack(
            ">10sIQQ16sB",
            center_id.encode("ascii").ljust(10, b"\x00")[:10],
            variant_id,
            not_before,
            not_after,
            recovered_seed,
            quorum_mask,
        )
        signature = self.authority_priv.sign(header)
        payload = header + signature
        assert len(payload) <= 200, f"Payload exceeded 200 bytes: {len(payload)}"

        log_audit(
            conn,
            "STAGE_4_RELEASE",
            "GREEN",
            f"Issued {len(payload)}-byte offline token for {center_id} (quorum_mask={bin(quorum_mask)})",
        )
        return payload


# ==============================================================================
# 4. OFFLINE CENTER UNLOCK (Fail-Closed + Local Signed Audit)
# ==============================================================================
def derive_center_key(master_seed: bytes, center_id: str) -> bytes:
    return hmac.new(master_seed, center_id.encode("utf-8"), hashlib.sha256).digest()


def offline_center_unlock(
    local_center_id: str,
    payload: bytes,
    authority_pub: Ed25519PublicKey,
    offline_db_path: str = OFFLINE_DB,
    now: int | None = None,
) -> dict:
    if len(payload) > 200 or len(payload) != 111:
        raise ValueError(f"Invalid offline payload size: {len(payload)} bytes")

    header, signature = payload[:47], payload[47:]
    authority_pub.verify(signature, header)

    raw_cid, variant_id, not_before, not_after, master_seed, quorum_mask = struct.unpack(
        ">10sIQQ16sB", header
    )
    token_center_id = raw_cid.rstrip(b"\x00").decode("ascii")

    if token_center_id != local_center_id:
        raise PermissionError(f"CENTER MISMATCH: Token is for {token_center_id}, not {local_center_id}!")
    if bin(quorum_mask).count("1") < 3:
        raise PermissionError("QUORUM FAILED: Fewer than 3 trustee bits set.")

    now = int(time.time()) if now is None else now
    if now < not_before:
        raise PermissionError("TIME-LOCKED: Release window has not opened yet.")
    if now > not_after:
        raise PermissionError("EXPIRED TOKEN: Release window has closed.")

    conn = sqlite3.connect(offline_db_path)
    row = conn.execute(
        "SELECT variant_id, bundle_sha256, encrypted_paper FROM local_bundle WHERE center_id = ?",
        (local_center_id,),
    ).fetchone()
    if not row:
        conn.close()
        raise FileNotFoundError(f"No pre-staged bundle found for {local_center_id}")

    stored_vid, expected_sha256, enc_blob = row
    if stored_vid != variant_id:
        conn.close()
        raise PermissionError("VARIANT MISMATCH: Pre-staged variant_id does not match token.")

    key = derive_center_key(master_seed, local_center_id)
    plaintext = AESGCM(key).decrypt(enc_blob[:12], enc_blob[12:], local_center_id.encode("utf-8"))
    actual_sha256 = hashlib.sha256(plaintext).hexdigest()
    if actual_sha256 != expected_sha256:
        conn.close()
        raise ValueError("INTEGRITY FAILURE: Decrypted bundle SHA-256 mismatch!")

    # Write local signed unlock audit entry (synced when offline center reconnects)
    local_sig = hashlib.sha256(f"{local_center_id}|{variant_id}|{now}|{actual_sha256}".encode()).hexdigest()
    conn.execute(
        """
        INSERT INTO local_unlock_audit (center_id, variant_id, unlocked_at, bundle_sha256, status, signature_hex)
        VALUES (?, ?, ?, ?, 'UNLOCKED', ?)
        """,
        (local_center_id, variant_id, now, actual_sha256, local_sig),
    )
    conn.commit()
    conn.close()
    return json.loads(plaintext.decode("utf-8"))


if __name__ == "__main__":
    print("--- PHASE 3: 3-OF-5 TRUSTEE GATE & OFFLINE UNLOCK ---\n")
    master_seed = hashlib.sha256(b"ghost-paper-master-seed-v1").digest()[:16]
    auth_priv = Ed25519PrivateKey.generate()
    auth_pub = auth_priv.public_key()

    central_conn = sqlite3.connect(CENTRAL_DB)
    gate = TrusteeReleaseGate(master_seed, auth_priv)
    release_tag = b"EXAM-2026-MORNING-RELEASE"

    # Out-of-order + retried approvals (Trustees 5, 2, duplicate 5, then 1)
    for tid in (5, 2, 5, 1):
        sig = gate.trustees[tid]["priv"].sign(release_tag)
        print(" ", gate.submit_approval(tid, sig, release_tag, central_conn))

    now = int(time.time())
    payload = gate.issue_offline_payload("CENTER_001", 1, now - 60, now + 1800, central_conn, now=now)
    print(f"\n[Token] Size = {len(payload)} bytes (Limit: 200 B) | Hex = {payload.hex()[:48]}...")

    # Valid offline unlock for CENTER_001
    paper = offline_center_unlock("CENTER_001", payload, auth_pub, now=now)
    print(f"[Unlock] CENTER_001 SUCCESS -> {len(paper['questions'])} questions decrypted.")

    # Fail-closed test: wrong center ID
    try:
        offline_center_unlock("CENTER_002", payload, auth_pub, now=now)
    except PermissionError as e:
        print(f"[Fail-Closed Test] BLOCKED as expected -> {e}")

    central_conn.close()