```python
import hashlib
import hmac
import json
import sqlite3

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


# 1. Create and populate the Central Database
central_conn = sqlite3.connect(":memory:")
central_conn.execute("PRAGMA foreign_keys = ON;")
central_cursor = central_conn.cursor()

central_cursor.executescript(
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
"""
)

if central_cursor.execute("SELECT COUNT(*) FROM setters").fetchone()[0] == 0:
    central_cursor.executemany(
        "INSERT INTO setters (name, public_key) VALUES (?, ?)",
        [(f"Setter_{i:02d}", f"pub_setter_{i:02d}") for i in range(1, 41)],
    )

if central_cursor.execute("SELECT COUNT(*) FROM centers").fetchone()[0] == 0:
    central_cursor.executemany(
        "INSERT INTO centers (center_id, center_name, public_key) VALUES (?, ?, ?)",
        [
            (f"CENTER_{c:03d}", f"Center {c:03d}", f"pub_center_{c:03d}")
            for c in range(1, 501)
        ],
    )

if central_cursor.execute("SELECT COUNT(*) FROM questions").fetchone()[0] == 0:
    labels = ["easy", "med", "diff"]
    q_idx = 0
    for sid in range(1, 41):
        for n in range(75):
            q_idx += 1
            tid = ((q_idx - 1) % 10) + 1
            lbl = labels[n % 3]
            score = DIFFICULTY_SCORES[lbl]
            payload = f"ENC_S{sid:02d}_Q{n+1:02d}_T{tid:02d}_{lbl}"
            q_hash = compute_q_hash(sid, tid, score, lbl, payload)
            sig = sign_q(sid, q_hash)
            central_cursor.execute(
                """
                INSERT INTO questions (
                    setter_id, topic_id, difficulty_score, difficulty_label,
                    encrypted_payload, question_hash, setter_sig
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
                (sid, tid, score, lbl, payload, q_hash, sig),
            )

    bank_hash = compute_bank_hash(central_conn)
    central_cursor.execute(
        "INSERT INTO question_bank_commits (total_questions, bank_sha256) VALUES (?, ?)",
        (3000, bank_hash),
    )

central_conn.commit()
q_total = central_cursor.execute("SELECT COUNT(*) FROM questions").fetchone()[0]
latest_commit = central_cursor.execute(
    "SELECT bank_sha256 FROM question_bank_commits ORDER BY commit_id DESC LIMIT 1"
).fetchone()[0]
print(
    "Stage 1 check -> questions:",
    q_total,
    "| bank hash intact:",
    latest_commit == compute_bank_hash(central_conn),
)
central_conn.close()


```

```text
Stage 1 check -> questions: 3000 | bank hash intact: True


```

Here is the complete, runnable Stage 1 script combining your database schema, foreign-key enforcement, setter/center/3,000-question seeding, per-question SHA-256 + setter signatures, and bank-level hash verification.

```python
import hashlib
import hmac
import json
import sqlite3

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


# 1. Create and populate the Central Database
central_conn = sqlite3.connect("central_exam.db")
central_conn.execute("PRAGMA foreign_keys = ON;")
central_cursor = central_conn.cursor()

central_cursor.executescript(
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
"""
)

# Seed 40 setters & 500 centers if empty
if central_cursor.execute("SELECT COUNT(*) FROM setters").fetchone()[0] == 0:
    central_cursor.executemany(
        "INSERT INTO setters (name, public_key) VALUES (?, ?)",
        [(f"Setter_{i:02d}", f"pub_setter_{i:02d}") for i in range(1, 41)],
    )

if central_cursor.execute("SELECT COUNT(*) FROM centers").fetchone()[0] == 0:
    central_cursor.executemany(
        "INSERT INTO centers (center_id, center_name, public_key) VALUES (?, ?, ?)",
        [
            (f"CENTER_{c:03d}", f"Center {c:03d}", f"pub_center_{c:03d}")
            for c in range(1, 501)
        ],
    )

# Seed 3,000 questions (75 per setter across 10 topics) if empty
if central_cursor.execute("SELECT COUNT(*) FROM questions").fetchone()[0] == 0:
    labels = ["easy", "med", "diff"]
    q_idx = 0
    for sid in range(1, 41):
        for n in range(75):
            q_idx += 1
            tid = ((q_idx - 1) % 10) + 1
            lbl = labels[n % 3]
            score = DIFFICULTY_SCORES[lbl]
            payload = f"ENC_S{sid:02d}_Q{n+1:02d}_T{tid:02d}_{lbl}"
            q_hash = compute_q_hash(sid, tid, score, lbl, payload)
            sig = sign_q(sid, q_hash)
            central_cursor.execute(
                """
                INSERT INTO questions (
                    setter_id, topic_id, difficulty_score, difficulty_label,
                    encrypted_payload, question_hash, setter_sig
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
                (sid, tid, score, lbl, payload, q_hash, sig),
            )

    bank_hash = compute_bank_hash(central_conn)
    central_cursor.execute(
        "INSERT INTO question_bank_commits (total_questions, bank_sha256) VALUES (?, ?)",
        (3000, bank_hash),
    )

central_conn.commit()
q_total = central_cursor.execute("SELECT COUNT(*) FROM questions").fetchone()[0]
latest_commit = central_cursor.execute(
    "SELECT bank_sha256 FROM question_bank_commits ORDER BY commit_id DESC LIMIT 1"
).fetchone()[0]
print(
    "Stage 1 check -> questions:",
    q_total,
    "| bank hash intact:",
    latest_commit == compute_bank_hash(central_conn),
)
central_conn.close()

# 2. Create the Offline Center Database
offline_conn = sqlite3.connect("offline_center.db")
offline_conn.execute("PRAGMA foreign_keys = ON;")
offline_cursor = offline_conn.cursor()

offline_cursor.executescript(
    """
CREATE TABLE IF NOT EXISTS local_bundle (
    center_id TEXT PRIMARY KEY,
    encrypted_paper BLOB NOT NULL,
    merkle_proof TEXT NOT NULL,
    trustee_pubkeys TEXT NOT NULL
);
"""
)
offline_conn.commit()
offline_conn.close()

print("Both central_exam.db and offline_center.db created and Stage 1 seeded!")

```