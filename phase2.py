import hashlib
import hmac
import json
import os
import random
import sqlite3
from collections import Counter, defaultdict
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

CENTRAL_DB = "central_exam.db"
OFFLINE_DB = "offline_center.db"
MAX_OVERLAP_THRESHOLD = 45  # Max shared questions allowed between any two variants
ZW_ZERO = "\u200b"
ZW_ONE = "\u200c"


def embed_watermark(text: str, center_id: str) -> str:
    binary = "".join(f"{ord(c):08b}" for c in center_id)
    zw_str = "".join(ZW_ONE if bit == "1" else ZW_ZERO for bit in binary)
    parts = text.split(" ", 1)
    return f"{parts[0]}{zw_str} {parts[1]}" if len(parts) > 1 else f"{text}{zw_str}"


def append_audit_log(conn: sqlite3.Connection, stage: str, flag: str, details: str):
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


def derive_center_key(master_seed: bytes, center_id: str) -> bytes:
    return hmac.new(master_seed, center_id.encode("utf-8"), hashlib.sha256).digest()


def encrypt_bundle(master_seed: bytes, center_id: str, plaintext_json: str) -> bytes:
    key = derive_center_key(master_seed, center_id)
    nonce = os.urandom(12)
    ciphertext = AESGCM(key).encrypt(
        nonce, plaintext_json.encode("utf-8"), center_id.encode("utf-8")
    )
    return nonce + ciphertext


def generate_variant(
    pool_by_bucket: dict[tuple[int, str], list[dict]],
    usage_counter: Counter,
    rng: random.Random,
) -> list[dict]:
    """
    Builds a 90-question variant:
    - 9 questions per topic (3 easy, 3 med, 3 diff)
    - Hard cap of <= 6 questions per setter
    - Prioritizes least-used questions to minimize cross-center overlap
    """
    selected = []
    setter_counts = Counter()

    for topic_id in range(1, 11):
        for diff in ("easy", "med", "diff"):
            candidates = list(pool_by_bucket[(topic_id, diff)])
            rng.shuffle(candidates)
            candidates.sort(key=lambda q: usage_counter[q["question_id"]])

            picked = 0
            for q in candidates:
                if setter_counts[q["setter_id"]] < 6:
                    selected.append(q)
                    setter_counts[q["setter_id"]] += 1
                    usage_counter[q["question_id"]] += 1
                    picked += 1
                    if picked == 3:
                        break
            if picked < 3:
                raise RuntimeError(f"Could not satisfy constraints for T{topic_id}/{diff}")

    return selected


def autocheck_variant(
    variant_questions: list[dict],
    existing_sets: list[set[int]],
    max_overlap: int = MAX_OVERLAP_THRESHOLD,
) -> tuple[str, list[str]]:
    """
    Returns ('GREEN', []) on pass, or ('RED', [reasons...]) on failure.
    """
    reasons = []
    qids = [q["question_id"] for q in variant_questions]
    q_set = set(qids)

    if len(qids) != 90:
        reasons.append(f"Total questions is {len(qids)}, expected 90.")
    if len(q_set) != len(qids):
        reasons.append("Duplicate question_id detected inside paper.")

    topic_counts = Counter(q["topic_id"] for q in variant_questions)
    for t in range(1, 11):
        if topic_counts[t] != 9:
            reasons.append(f"Topic {t} has {topic_counts[t]} questions, expected 9.")

    diff_counts = Counter(q["difficulty_label"] for q in variant_questions)
    if dict(diff_counts) != {"easy": 30, "med": 30, "diff": 30}:
        reasons.append(f"Difficulty split invalid: {dict(diff_counts)}")

    setter_counts = Counter(q["setter_id"] for q in variant_questions)
    over_cap = {s: c for s, c in setter_counts.items() if c > 6}
    if over_cap:
        reasons.append(f"Setter cap (>6) violated: {over_cap}")

    for idx, prev_set in enumerate(existing_sets, start=1):
        overlap = len(q_set & prev_set)
        if overlap > max_overlap:
            reasons.append(f"Overlap {overlap} with variant #{idx} exceeds max {max_overlap}.")
            break

    return ("GREEN", []) if not reasons else ("RED", reasons)


def run_phase2(num_centers: int = 500, master_seed: bytes | None = None):
    if master_seed is None:
        master_seed = hashlib.sha256(b"ghost-paper-master-seed-v1").digest()[:16]

    central_conn = sqlite3.connect(CENTRAL_DB)
    central_conn.execute("PRAGMA foreign_keys = ON;")
    offline_conn = sqlite3.connect(OFFLINE_DB)

    rows = central_conn.execute(
        """
        SELECT question_id, setter_id, topic_id, difficulty_label, encrypted_payload
        FROM questions ORDER BY question_id ASC
        """
    ).fetchall()

    pool_by_bucket = defaultdict(list)
    for qid, sid, tid, diff, payload in rows:
        pool_by_bucket[(tid, diff)].append(
            {
                "question_id": qid,
                "setter_id": sid,
                "topic_id": tid,
                "difficulty_label": diff,
                "text": payload,
            }
        )

    centers = [
        r[0]
        for r in central_conn.execute(
            "SELECT center_id FROM centers ORDER BY center_id ASC LIMIT ?",
            (num_centers,),
        ).fetchall()
    ]

    usage_counter = Counter()
    existing_sets = []
    rng = random.Random(2026)
    prev_record_hash = "GENESIS"
    green_count = 0

    for idx, center_id in enumerate(centers, start=1):
        variant = generate_variant(pool_by_bucket, usage_counter, rng)
        flag, reasons = autocheck_variant(variant, existing_sets)

        if flag == "RED":
            append_audit_log(
                central_conn, "STAGE_3_AUTOCHECK", "RED", f"{center_id}: {'; '.join(reasons)}"
            )
            continue

        green_count += 1
        qids = [q["question_id"] for q in variant]
        existing_sets.append(set(qids))

        # Watermark each question for this center and seal with SHA-256
        watermarked_paper = [
            {"question_id": q["question_id"], "text": embed_watermark(q["text"], center_id)}
            for q in variant
        ]
        paper_json = json.dumps(
            {"center_id": center_id, "variant_id": idx, "questions": watermarked_paper},
            sort_keys=True,
        )
        bundle_sha256 = hashlib.sha256(paper_json.encode("utf-8")).hexdigest()
        encrypted_blob = encrypt_bundle(master_seed, center_id, paper_json)

        wm_seed = hashlib.sha256(f"{center_id}:{bundle_sha256}".encode()).hexdigest()[:16]
        central_conn.execute(
            """
            INSERT OR REPLACE INTO paper_assignments
            (assignment_id, center_id, question_ids_json, watermark_seed, paper_merkle_leaf, prev_record_hash)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (idx, center_id, json.dumps(qids), wm_seed, bundle_sha256, prev_record_hash),
        )
        prev_record_hash = hashlib.sha256(
            f"{prev_record_hash}|{center_id}|{bundle_sha256}".encode()
        ).hexdigest()

        offline_conn.execute(
            """
            INSERT OR REPLACE INTO local_bundle
            (center_id, variant_id, bundle_sha256, encrypted_paper, merkle_proof, trustee_pubkeys)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (center_id, idx, bundle_sha256, encrypted_blob, bundle_sha256, "PENDING_PHASE3_KEYS"),
        )

        if idx <= 3 or idx == num_centers:
            append_audit_log(
                central_conn, "STAGE_3_AUTOCHECK", "GREEN", f"{center_id} sealed ({bundle_sha256[:12]})"
            )

    # Demo Red-Flag check (intentionally broken set: 7 questions from Setter 1)
    broken_set = list(existing_sets[0])
    bad_variant = [
        {"question_id": i, "setter_id": 1, "topic_id": (i % 10) + 1, "difficulty_label": "easy"}
        for i in range(1, 91)
    ]
    bad_flag, bad_reasons = autocheck_variant(bad_variant, existing_sets)
    append_audit_log(
        central_conn, "STAGE_3_DEMO_RED", bad_flag, f"Broken set rejected: {'; '.join(bad_reasons)}"
    )

    central_conn.commit()
    offline_conn.commit()
    central_conn.close()
    offline_conn.close()

    print(f"[Phase 2] Generated, AutoChecked & Sealed {green_count}/{num_centers} GREEN variants.")
    print(f"[Phase 2] Red-Flag Demo -> {bad_flag}: {bad_reasons[0]}")


if __name__ == "__main__":
    run_phase2()