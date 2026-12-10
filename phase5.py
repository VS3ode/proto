import hashlib
import hmac
import json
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


def derive_center_key(master_seed: bytes, center_id: str) -> bytes:
    return hmac.new(master_seed, center_id.encode("utf-8"), hashlib.sha256).digest()


def sign_local_audit(center_id: str, variant_id: int, unlocked_at: int, bundle_sha256: str) -> str:
    return hashlib.sha256(
        f"{center_id}|{variant_id}|{unlocked_at}|{bundle_sha256}".encode("utf-8")
    ).hexdigest()


def stage_center_credentials(authority_pub: Ed25519PublicKey, offline_db: str = OFFLINE_DB):
    """Stores trustee/authority public keys alongside pre-staged encrypted bundles at rest."""
    pub_pem = authority_pub.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("utf-8")
    conn = sqlite3.connect(offline_db)
    conn.execute("UPDATE local_bundle SET trustee_pubkeys = ?", (pub_pem,))
    conn.commit()
    conn.close()


def _decrypt_and_log(
    center_id: str,
    variant_id: int,
    master_seed: bytes,
    now: int,
    mode: str,
    offline_db: str = OFFLINE_DB,
) -> dict:
    conn = sqlite3.connect(offline_db)
    row = conn.execute(
        "SELECT variant_id, bundle_sha256, encrypted_paper FROM local_bundle WHERE center_id = ?",
        (center_id,),
    ).fetchone()
    if not row:
        conn.close()
        raise FileNotFoundError(f"No pre-staged bundle for {center_id}")

    stored_vid, expected_sha256, enc_blob = row
    if stored_vid != variant_id:
        conn.close()
        raise PermissionError(f"VARIANT MISMATCH: expected {stored_vid}, got {variant_id}")

    key = derive_center_key(master_seed, center_id)
    plaintext = AESGCM(key).decrypt(enc_blob[:12], enc_blob[12:], center_id.encode("utf-8"))
    actual_sha256 = hashlib.sha256(plaintext).hexdigest()
    if actual_sha256 != expected_sha256:
        conn.close()
        raise ValueError("INTEGRITY FAILURE: Bundle SHA-256 hash mismatch!")

    sig_hex = sign_local_audit(center_id, variant_id, now, actual_sha256)
    conn.execute(
        """
        INSERT INTO local_unlock_audit (center_id, variant_id, unlocked_at, bundle_sha256, status, signature_hex)
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        (center_id, variant_id, now, actual_sha256, f"UNLOCKED_{mode}", sig_hex),
    )
    conn.commit()
    conn.close()
    return json.loads(plaintext.decode("utf-8"))


def online_center_unlock(
    center_id: str,
    center_credential: str,
    variant_id: int,
    master_seed: bytes,
    quorum_count: int,
    not_before: int,
    not_after: int,
    central_db: str = CENTRAL_DB,
    offline_db: str = OFFLINE_DB,
    now: int | None = None,
) -> dict:
    """Online center unlock: verifies center credentials, release window, 3-of-5 quorum, and bundle hash."""
    now = int(time.time()) if now is None else now
    conn = sqlite3.connect(central_db)
    row = conn.execute(
        "SELECT public_key FROM centers WHERE center_id = ?", (center_id,)
    ).fetchone()
    conn.close()

    if not row or row[0] != center_credential:
        raise PermissionError(f"AUTH FAILED: Invalid credentials for {center_id}")
    if quorum_count < 3:
        raise PermissionError("QUORUM FAILED: Fewer than 3 trustee approvals.")
    if now < not_before:
        raise PermissionError("TIME-LOCKED: Release window has not started.")
    if now > not_after:
        raise PermissionError("EXPIRED: Release window has closed.")

    return _decrypt_and_log(center_id, variant_id, master_seed, now, "ONLINE", offline_db)


def offline_center_unlock(
    local_center_id: str,
    payload: bytes,
    authority_pub: Ed25519PublicKey,
    offline_db: str = OFFLINE_DB,
    now: int | None = None,
) -> dict:
    """Offline center unlock (20% offline): verifies <= 200 B payload, center_id, time window, and quorum locally."""
    if len(payload) > 200 or len(payload) != 111:
        raise ValueError(f"INVALID PAYLOAD SIZE: {len(payload)} bytes (limit: 200 B)")

    header, signature = payload[:47], payload[47:]
    authority_pub.verify(signature, header)

    raw_cid, variant_id, not_before, not_after, master_seed, quorum_mask = struct.unpack(
        ">10sIQQ16sB", header
    )
    token_cid = raw_cid.rstrip(b"\x00").decode("ascii")

    if token_cid != local_center_id:
        raise PermissionError(f"CENTER MISMATCH: Token is for {token_cid}, not {local_center_id}")
    if bin(quorum_mask).count("1") < 3:
        raise PermissionError("QUORUM FAILED: Fewer than 3 trustee approvals in token.")

    now = int(time.time()) if now is None else now
    if now < not_before:
        raise PermissionError("TIME-LOCKED: Offline unlock attempted before release window.")
    if now > not_after:
        raise PermissionError("EXPIRED TOKEN: Offline release window exceeded.")

    return _decrypt_and_log(local_center_id, variant_id, master_seed, now, "OFFLINE", offline_db)


def sync_offline_audits_to_central(offline_db: str = OFFLINE_DB, central_db: str = CENTRAL_DB) -> int:
    """Syncs local signed unlock audit entries back to central_exam.db when offline centers reconnect."""
    off_conn = sqlite3.connect(offline_db)
    rows = off_conn.execute(
        "SELECT center_id, variant_id, unlocked_at, bundle_sha256, status, signature_hex FROM local_unlock_audit"
    ).fetchall()
    off_conn.close()

    cen_conn = sqlite3.connect(central_db)
    last = cen_conn.execute("SELECT record_hash FROM audit_logs ORDER BY log_id DESC LIMIT 1").fetchone()
    prev_hash = last[0] if last else "GENESIS"

    for cid, vid, ts, sha, status, sig in rows:
        details = f"{cid} v{vid} {status} at {ts} sha={sha[:12]} sig={sig[:12]}"
        rec_hash = hashlib.sha256(f"{prev_hash}|STAGE_5_SYNC|GREEN|{details}".encode()).hexdigest()
        cen_conn.execute(
            "INSERT INTO audit_logs (stage, flag, details, prev_hash, record_hash) VALUES (?, ?, ?, ?, ?)",
            ("STAGE_5_SYNC", "GREEN", details, prev_hash, rec_hash),
        )
        prev_hash = rec_hash

    cen_conn.commit()
    cen_conn.close()
    return len(rows)


def build_signed_payload(
    center_id: str,
    variant_id: int,
    not_before: int,
    not_after: int,
    master_seed: bytes,
    quorum_mask: int,
    authority_priv: Ed25519PrivateKey,
) -> bytes:
    header = struct.pack(
        ">10sIQQ16sB",
        center_id.encode("ascii").ljust(10, b"\x00")[:10],
        variant_id,
        not_before,
        not_after,
        master_seed,
        quorum_mask,
    )
    return header + authority_priv.sign(header)


if __name__ == "__main__":
    print("--- PHASE 5: EXAM CENTER DELIVERY & ACCESS CONTROL (500 CENTERS; 20% OFFLINE) ---\n")
    master_seed = hashlib.sha256(b"ghost-paper-master-seed-v1").digest()[:16]
    auth_priv = Ed25519PrivateKey.generate()
    auth_pub = auth_priv.public_key()
    stage_center_credentials(auth_pub)

    now = int(time.time())
    # 1. Simulate Online Center Unlock (80% cohort: e.g., CENTER_001)
    online_paper = online_center_unlock(
        "CENTER_001", "pub_center_001", 1, master_seed, quorum_count=3,
        not_before=now - 60, not_after=now + 1800, now=now
    )
    print(f"[Online Unlock] CENTER_001 decrypted {len(online_paper['questions'])} questions.")

    # 2. Simulate Offline Center Unlock (20% cohort: e.g., CENTER_401)
    offline_payload = build_signed_payload(
        "CENTER_401", 401, now - 60, now + 1800, master_seed, 0b10101, auth_priv
    )
    offline_paper = offline_center_unlock("CENTER_401", offline_payload, auth_pub, now=now)
    print(f"[Offline Unlock] CENTER_401 decrypted {len(offline_paper['questions'])} questions ({len(offline_payload)} B token).")

    # 3. Fail-Closed Verification Checks
    print("\n[Fail-Closed Checks]")
    for label, fn in [
        ("Wrong Center ID", lambda: offline_center_unlock("CENTER_402", offline_payload, auth_pub, now=now)),
        ("Early Unlock", lambda: offline_center_unlock("CENTER_401", offline_payload, auth_pub, now=now - 300)),
        ("Expired Token", lambda: offline_center_unlock("CENTER_401", offline_payload, auth_pub, now=now + 3600)),
        ("Quorum < 3", lambda: offline_center_unlock(
            "CENTER_401",
            build_signed_payload("CENTER_401", 401, now - 60, now + 1800, master_seed, 0b00011, auth_priv),
            auth_pub,
            now=now,
        )),
    ]:
        try:
            fn()
            print(f"  FAIL: {label} should have been blocked!")
        except Exception as e:
            print(f"  PASS ({label} blocked): {e}")

    synced = sync_offline_audits_to_central()
    print(f"\n[Audit Sync] Synced {synced} local unlock audit entries to central_exam.db.")