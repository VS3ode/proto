import sqlite3

# 1. Create the Central Database
central_conn = sqlite3.connect("central_exam.db")
central_cursor = central_conn.cursor()

central_cursor.executescript("""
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
central_conn.commit()
central_conn.close()

# 2. Create the Offline Center Database
offline_conn = sqlite3.connect("offline_center.db")
offline_cursor = offline_conn.cursor()

offline_cursor.executescript("""
CREATE TABLE IF NOT EXISTS local_bundle (
    center_id TEXT PRIMARY KEY,
    encrypted_paper BLOB NOT NULL,
    merkle_proof TEXT NOT NULL,
    trustee_pubkeys TEXT NOT NULL
);
""")
offline_conn.commit()
offline_conn.close()

print("Both central_exam.db and offline_center.db created successfully!")
