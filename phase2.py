import sqlite3
import json
import random
import hashlib
import hmac
import os

# ==============================================================================
# CONFIGURATION (STRICTLY MATCHING GHOST PAPER FIXED CONDITIONS)
# ==============================================================================
NUM_SETTERS = 40
QUESTIONS_PER_SETTER = 75       # 40 * 75 = 3,000 total questions
NUM_TOPICS = 10                 # 300 questions per topic
NUM_CENTERS = 500
QUESTIONS_PER_PAPER = 90        # 9 per topic, max 6 per setter

TOPICS = [
    "Algorithms", "Data Structures", "Operating Systems", "Computer Networks",
    "Database Systems", "Cryptography", "Computer Architecture", "Compiler Design",
    "Software Engineering", "Discrete Mathematics"
]

ZW_ZERO = "\u200b"
ZW_ONE  = "\u200c"

def embed_watermark(text: str, center_id: str) -> str:
    binary = "".join(f"{ord(c):08b}" for c in center_id)
    zw_str = "".join(ZW_ONE if bit == "1" else ZW_ZERO for bit in binary)
    parts = text.split(" ", 1)
    return f"{parts[0]}{zw_str} {parts[1]}" if len(parts) > 1 else f"{text}{zw_str}"

def encrypt_for_center_standalone(master_seed: bytes, center_id: str, plaintext_paper: str) -> bytes:
    key = hmac.new(master_seed, center_id.encode("utf-8"), hashlib.sha256).digest()
    nonce = os.urandom(12)
    pt_bytes = plaintext_paper.encode("utf-8")
    stream = bytearray()
    counter = 0
    while len(stream) < len(pt_bytes):
        stream.extend(hashlib.sha256(key + nonce + counter.to_bytes(4, "big")).digest())
        counter += 1
    ciphertext = bytes(a ^ b for a, b in zip(pt_bytes, stream[:len(pt_bytes)]))
    mac = hmac.new(key, nonce + center_id.encode("utf-8") + ciphertext, hashlib.sha256).digest()
    return nonce + mac + ciphertext

def ensure_tables():
    conn = sqlite3.connect("central_exam.db")
    conn.executescript("""
    CREATE TABLE IF NOT EXISTS setters (
        setter_id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL,
        public_key TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS questions (
        question_id INTEGER PRIMARY KEY AUTOINCREMENT,
        setter_id INTEGER REFERENCES setters(setter_id),
        topic_id INTEGER CHECK (topic_id BETWEEN 1 AND 10),
        difficulty_score REAL NOT NULL,
        encrypted_payload TEXT NOT NULL,
        question_hash TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS centers (
        center_id TEXT PRIMARY KEY,
        center_name TEXT NOT NULL,
        public_key TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS paper_assignments (
        assignment_id INTEGER PRIMARY KEY AUTOINCREMENT,
        center_id TEXT REFERENCES centers(center_id),
        question_ids_json TEXT NOT NULL,
        watermark_seed TEXT NOT NULL,
        paper_merkle_leaf TEXT NOT NULL,
        prev_record_hash TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS trustee_approvals (
        trustee_id INTEGER PRIMARY KEY,
        trustee_name TEXT NOT NULL,
        encrypted_share TEXT,
        approved INTEGER DEFAULT 0
    );
    """)
    conn.commit()
    conn.close()

    off_conn = sqlite3.connect("offline_center.db")
    off_conn.executescript("""
    CREATE TABLE IF NOT EXISTS local_bundle (
        center_id TEXT PRIMARY KEY,
        encrypted_paper BLOB NOT NULL,
        merkle_proof TEXT NOT NULL,
        trustee_pubkeys TEXT NOT NULL
    );
    """)
    off_conn.commit()
    off_conn.close()

def run_phase2():
    print("--- GHOST PAPER: STANDALONE PHASE 2 BRIDGE ---\n")
    ensure_tables()

    conn = sqlite3.connect("central_exam.db")
    cur = conn.cursor()

    cur.executescript("""
        DELETE FROM paper_assignments;
        DELETE FROM questions;
        DELETE FROM setters;
        DELETE FROM centers;
    """)

    # 1. Insert 40 Setters
    setters_data = [(f"Prof. Setter_{i:02d}", f"pubkey_setter_{i:02d}") for i in range(1, NUM_SETTERS + 1)]
    cur.executemany("INSERT INTO setters (name, public_key) VALUES (?, ?)", setters_data)
    print(f"[1] Inserted {NUM_SETTERS} setters.")

    # 2. Insert 3,000 Questions (75 per setter across 10 topics)
    questions_rows = []
    q_counter = 1
    for setter_id in range(1, NUM_SETTERS + 1):
        for item_idx in range(QUESTIONS_PER_SETTER):
            topic_id = ((setter_id + item_idx) % NUM_TOPICS) + 1
            topic_name = TOPICS[topic_id - 1]
            difficulty = round(0.30 + ((q_counter * 7) % 61) / 100.0, 2)
            q_text = (
                f"Q{q_counter} [{topic_name}]: Evaluate concept #{item_idx+1} "
                f"by Setter-{setter_id:02d} for scenario {q_counter % 17}?"
            )
            q_hash = hashlib.sha256(q_text.encode("utf-8")).hexdigest()
            questions_rows.append((setter_id, topic_id, difficulty, q_text, q_hash))
            q_counter += 1

    cur.executemany(
        """INSERT INTO questions (setter_id, topic_id, difficulty_score, encrypted_payload, question_hash)
           VALUES (?, ?, ?, ?, ?)""",
        questions_rows
    )
    conn.commit()
    print(f"[2] Inserted {len(questions_rows)} questions across {NUM_TOPICS} topics.")

    cur.execute("SELECT question_id, setter_id, topic_id, encrypted_payload FROM questions")
    by_topic = {t: [] for t in range(1, NUM_TOPICS + 1)}
    q_lookup = {}
    for qid, sid, tid, text in cur.fetchall():
        by_topic[tid].append((qid, sid))
        q_lookup[qid] = text

    # 3. Insert 500 Centers & Generate Balanced 90-Question Papers
    centers_data = [(f"CTR-{i:03d}", f"Exam Center {i:03d}", f"pubkey_ctr_{i:03d}") for i in range(1, NUM_CENTERS + 1)]
    cur.executemany("INSERT INTO centers (center_id, center_name, public_key) VALUES (?, ?, ?)", centers_data)

    master_seed = hashlib.sha256(b"GHOST_PAPER_ASTRA_2026_MASTER_SEED").digest()[:16]
    authority_secret = hashlib.sha256(b"GHOST_PAPER_ASTRA_2026_AUTH_KEY").hexdigest()

    off_conn = sqlite3.connect("offline_center.db")
    off_cur = off_conn.cursor()
    off_cur.execute("DELETE FROM local_bundle")

    prev_hash = "0" * 64
    merkle_leaves = []

    for c_idx in range(1, NUM_CENTERS + 1):
        center_id = f"CTR-{c_idx:03d}"
        rng = random.Random(f"SEED-{center_id}")

        selected_qids = []
        setter_counts = {}

        for tid in range(1, NUM_TOPICS + 1):
            candidates = list(by_topic[tid])
            rng.shuffle(candidates)
            picked = 0
            for qid, sid in candidates:
                if setter_counts.get(sid, 0) < 6:
                    selected_qids.append(qid)
                    setter_counts[sid] = setter_counts.get(sid, 0) + 1
                    picked += 1
                    if picked == 9:
                        break

        rng.shuffle(selected_qids)
        qids_json = json.dumps(selected_qids)
        wm_seed = hashlib.sha256(f"WM-{center_id}".encode()).hexdigest()[:16]

        leaf_payload = f"{center_id}:{qids_json}:{wm_seed}:{prev_hash}".encode("utf-8")
        merkle_leaf = hashlib.sha256(leaf_payload).hexdigest()
        merkle_leaves.append(merkle_leaf)

        cur.execute(
            """INSERT INTO paper_assignments 
               (center_id, question_ids_json, watermark_seed, paper_merkle_leaf, prev_record_hash)
               VALUES (?, ?, ?, ?, ?)""",
            (center_id, qids_json, wm_seed, merkle_leaf, prev_hash)
        )
        prev_hash = merkle_leaf

        paper_lines = [f"=== GHOST PAPER OFFICIAL EXAM | {center_id} ==="]
        for idx, qid in enumerate(selected_qids, start=1):
            paper_lines.append(f"{idx}. {embed_watermark(q_lookup[qid], center_id)}")

        encrypted_blob = encrypt_for_center_standalone(master_seed, center_id, "\n".join(paper_lines))
        off_cur.execute(
            """INSERT INTO local_bundle (center_id, encrypted_paper, merkle_proof, trustee_pubkeys)
               VALUES (?, ?, ?, ?)""",
            (center_id, encrypted_blob, merkle_leaf, authority_secret)
        )

    conn.commit()
    off_conn.commit()
    conn.close()
    off_conn.close()

    merkle_root = hashlib.sha256("".join(merkle_leaves).encode("utf-8")).hexdigest()
    print(f"[3] Generated {NUM_CENTERS} unique 90-question papers.")
    print(f"[4] Saved {NUM_CENTERS} encrypted center bundles into offline_center.db.")
    print(f"[5] Global Merkle Root: {merkle_root}\n")
    print("SUCCESS: Phase 2 database bridge completed cleanly!")

if __name__ == "__main__":
    run_phase2()
