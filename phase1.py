import hashlib
import hmac
import json
import sqlite3

CENTRAL_DB = "central_exam.db"
OFFLINE_DB = "offline_center.db"
DEMO_SECRET = b"ghost-paper-demo-secret"
DIFFICULTY_SCORES = {"easy": 0.25, "med": 0.55, "diff": 0.85}


def compute_q_hash(
    setter_id: int,
    topic_id: int,
    diff_score: float,
    diff_label: str,
    payload: str,
) -> str:
    canonical = json.dumps(
        {
            "setter_id": setter_id,
            "topic_id": topic_id,
            "difficulty_score": round(float(diff_score), 4),
            "difficulty_label": diff_label,
            "encrypted_payload": payload,
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def sign_q(setter_id: int, q_hash: str) -> str:
    return hmac.new(
        DEMO_SECRET, f"{setter_id}:{q_hash}".encode("utf-8"), hashlib.sha256
    ).hexdigest()


def compute_bank_hash(conn: sqlite3.Connection) -> str:
    rows = conn.execute(
        """
        SELECT question_id, setter_id, topic_id, difficulty_score,
               difficulty_label, encrypted_payload, question_hash, setter_sig
        FROM questions ORDER BY question_id ASC
        """
    ).fetchall()
    canonical = json.dumps(
        [
            {
                "question_id": r[0],
                "setter_id": r[1],
                "topic_id": r[2],
                "difficulty_score": round(float(r[3]), 4),
                "difficulty_label": r[4],
                "encrypted_payload": r[5],
                "question_hash": r[6],
                "setter_sig": r[7],
            }
            for r in rows
        ],
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def verify_question_bank(conn: sqlite3.Connection) -> tuple[bool, str]:
    rows = conn.execute(
        """
        SELECT question_id, setter_id, topic_id, difficulty_score,
               difficulty_label, encrypted_payload, question_hash, setter_sig
        FROM questions
        """
    ).fetchall()
    if len(rows) != 3000:
        return False, f"Expected 3000 questions, found {len(rows)}"

    for qid, sid, tid, score, lbl, payload, q_hash, sig in rows:
        if not (1 <= tid <= 10) or lbl not in DIFFICULTY_SCORES:
            return False, f"Invalid metadata on question_id={qid}"
        expected_hash = compute_q_hash(sid, tid, score, lbl, payload)
        if q_hash != expected_hash:
            return False, f"Hash mismatch on question_id={qid}"
        if sig != sign_q(sid, q_hash):
            return False, f"Setter signature invalid on question_id={qid}"

    latest_commit = conn.execute(
        "SELECT bank_sha256 FROM question_bank_commits ORDER BY commit_id DESC LIMIT 1"
    ).fetchone()
    if not latest_commit or latest_commit[0] != compute_bank_hash(conn):
        return False, "Canonical bank SHA-256 commit mismatch!"

    return True, "All 3,000 questions, setter signatures, and bank SHA-256 verified."


def init_databases():
    central_conn = sqlite3.connect(CENTRAL_DB)
    central_conn.execute("PRAGMA foreign_keys = ON;")
    cur = central_conn.cursor()

    cur.executescript(
        """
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
            difficulty_label TEXT NOT NULL CHECK (difficulty_label IN ('easy', 'med', 'diff')),
            encrypted_payload TEXT NOT NULL,
            question_hash TEXT NOT NULL,
            setter_sig TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS question_bank_commits (
            commit_id INTEGER PRIMARY KEY AUTOINCREMENT,
            total_questions INTEGER NOT NULL,
            bank_sha256 TEXT NOT NULL,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP
        );

        CREATE TABLE IF NOT EXISTS centers (
            center_id TEXT PRIMARY KEY,
            center_name TEXT NOT NULL,
            public_key TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS paper_assignments (
            assignment_id INTEGER PRIMARY KEY AUTOINCREMENT,
            center_id TEXT UNIQUE REFERENCES centers(center_id),
            question_ids_json TEXT NOT NULL,
            watermark_seed TEXT NOT NULL,
            paper_merkle_leaf TEXT NOT NULL,
            prev_record_hash TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS trustee_approvals (
            trustee_id INTEGER PRIMARY KEY,
            trustee_name TEXT NOT NULL,
            public_key_pem TEXT NOT NULL,
            encrypted_share TEXT,
            approved INTEGER DEFAULT 0
        );

        CREATE TABLE IF NOT EXISTS audit_logs (
            log_id INTEGER PRIMARY KEY AUTOINCREMENT,
            stage TEXT NOT NULL,
            flag TEXT NOT NULL,
            details TEXT NOT NULL,
            prev_hash TEXT NOT NULL,
            record_hash TEXT NOT NULL,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP
        );
        """
    )

    if cur.execute("SELECT COUNT(*) FROM setters").fetchone()[0] == 0:
        cur.executemany(
            "INSERT INTO setters (name, public_key) VALUES (?, ?)",
            [(f"Setter_{i:02d}", f"pub_setter_{i:02d}") for i in range(1, 41)],
        )

    if cur.execute("SELECT COUNT(*) FROM centers").fetchone()[0] == 0:
        cur.executemany(
            "INSERT INTO centers (center_id, center_name, public_key) VALUES (?, ?, ?)",
            [(f"CENTER_{c:03d}", f"Center {c:03d}", f"pub_center_{c:03d}") for c in range(1, 501)],
        )

    if cur.execute("SELECT COUNT(*) FROM questions").fetchone()[0] == 0:
        labels = ["easy", "med", "diff"]
        q_idx = 0
        for sid in range(1, 41):
            for n in range(75):
                q_idx += 1
                tid = ((q_idx - 1) % 10) + 1
                lbl = labels[n % 3]
                score = DIFFICULTY_SCORES[lbl]
                payload = (
                    f"Question {q_idx:04d} (Topic {tid:02d}, {lbl.upper()}, Setter {sid:02d}): "
                    f"Solve core engineering concept #{q_idx} for module {tid}."
                )
                q_hash = compute_q_hash(sid, tid, score, lbl, payload)
                sig = sign_q(sid, q_hash)
                cur.execute(
                    """
                    INSERT INTO questions (
                        setter_id, topic_id, difficulty_score, difficulty_label,
                        encrypted_payload, question_hash, setter_sig
                    ) VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (sid, tid, score, lbl, payload, q_hash, sig),
                )

        bank_hash = compute_bank_hash(central_conn)
        cur.execute(
            "INSERT INTO question_bank_commits (total_questions, bank_sha256) VALUES (?, ?)",
            (3000, bank_hash),
        )

    central_conn.commit()
    ok, msg = verify_question_bank(central_conn)
    print(f"[Phase 1] Verification: {ok} | {msg}")
    central_conn.close()

    offline_conn = sqlite3.connect(OFFLINE_DB)
    offline_conn.execute("PRAGMA foreign_keys = ON;")
    offline_conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS local_bundle (
            center_id TEXT PRIMARY KEY,
            variant_id INTEGER NOT NULL,
            bundle_sha256 TEXT NOT NULL,
            encrypted_paper BLOB NOT NULL,
            merkle_proof TEXT NOT NULL,
            trustee_pubkeys TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS local_unlock_audit (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            center_id TEXT NOT NULL,
            variant_id INTEGER NOT NULL,
            unlocked_at INTEGER NOT NULL,
            bundle_sha256 TEXT NOT NULL,
            status TEXT NOT NULL,
            signature_hex TEXT NOT NULL
        );
        """
    )
    offline_conn.commit()
    offline_conn.close()
    print("[Phase 1] central_exam.db and offline_center.db initialized.")


if __name__ == "__main__":
    init_databases()