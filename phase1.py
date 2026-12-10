import hashlib
import hmac
import json
import os
import socketserver
import sqlite3
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

CENTRAL_DB = "central_exam.db"
OFFLINE_DB = "offline_center.db"
DEMO_SECRET = b"ghost-paper-demo-secret"
DIFFICULTY_SCORES = {"easy": 0.25, "med": 0.55, "diff": 0.85}


class ReusableHTTPServer(HTTPServer):
    allow_reuse_address = True


def compute_q_hash(
    setter_id: int,
    topic_id: int,
    diff_score: float,
    diff_label: str,
    payload: str,
) -> str:
    canonical = json.dumps(
        {
            "setter_id": int(setter_id),
            "topic_id": int(topic_id),
            "difficulty_score": round(float(diff_score), 4),
            "difficulty_label": str(diff_label),
            "encrypted_payload": str(payload),
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def sign_q(setter_id: int, q_hash: str) -> str:
    return hmac.new(
        DEMO_SECRET, f"{int(setter_id)}:{q_hash}".encode("utf-8"), hashlib.sha256
    ).hexdigest()


def verify_q_row(qid: int, sid: int, tid: int, score: float, lbl: str, payload: str, q_hash: str, sig: str) -> str | None:
    if not (1 <= int(tid) <= 10):
        return f"Invalid topic_id={tid} on question_id={qid}"
    if lbl not in DIFFICULTY_SCORES:
        return f"Invalid difficulty_label={lbl} on question_id={qid}"
    if compute_q_hash(sid, tid, score, lbl, payload) != q_hash:
        return f"Hash mismatch on question_id={qid}"
    if not hmac.compare_digest(sign_q(sid, q_hash), sig):
        return f"Setter signature invalid on question_id={qid}"
    return None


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


def verify_question_bank(conn: sqlite3.Connection, require_3000: bool = False) -> tuple[bool, str, list[str]]:
    rows = conn.execute(
        """
        SELECT question_id, setter_id, topic_id, difficulty_score,
               difficulty_label, encrypted_payload, question_hash, setter_sig
        FROM questions ORDER BY question_id ASC
        """
    ).fetchall()

    issues: list[str] = []
    if require_3000 and len(rows) != 3000:
        issues.append(f"Expected 3000 questions, found {len(rows)}")

    for qid, sid, tid, score, lbl, payload, q_hash, sig in rows:
        err = verify_q_row(qid, sid, tid, score, lbl, payload, q_hash, sig)
        if err:
            issues.append(err)

    latest_commit = conn.execute(
        "SELECT bank_sha256 FROM question_bank_commits ORDER BY commit_id DESC LIMIT 1"
    ).fetchone()
    live_hash = compute_bank_hash(conn)
    if not latest_commit or latest_commit[0] != live_hash:
        issues.append("Canonical bank SHA-256 commit mismatch!")

    if issues:
        return False, issues[0], issues
    return True, f"Verified {len(rows)} questions, setter signatures, and bank SHA-256.", []


def init_databases(seed_if_empty: bool = True):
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

    if seed_if_empty and cur.execute("SELECT COUNT(*) FROM setters").fetchone()[0] == 0:
        cur.executemany(
            "INSERT INTO setters (name, public_key) VALUES (?, ?)",
            [(f"Setter_{i:02d}", f"pub_setter_{i:02d}") for i in range(1, 41)],
        )

    if seed_if_empty and cur.execute("SELECT COUNT(*) FROM centers").fetchone()[0] == 0:
        cur.executemany(
            "INSERT INTO centers (center_id, center_name, public_key) VALUES (?, ?, ?)",
            [(f"CENTER_{c:03d}", f"Center {c:03d}", f"pub_center_{c:03d}") for c in range(1, 501)],
        )

    if seed_if_empty and cur.execute("SELECT COUNT(*) FROM questions").fetchone()[0] == 0:
        labels = ["easy", "med", "diff"]
        q_idx = 0
        rows_to_insert = []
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
                rows_to_insert.append((sid, tid, score, lbl, payload, q_hash, sig))

        cur.executemany(
            """
            INSERT INTO questions (
                setter_id, topic_id, difficulty_score, difficulty_label,
                encrypted_payload, question_hash, setter_sig
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            rows_to_insert,
        )

        bank_hash = compute_bank_hash(central_conn)
        cur.execute(
            "INSERT INTO question_bank_commits (total_questions, bank_sha256) VALUES (?, ?)",
            (len(rows_to_insert), bank_hash),
        )

    central_conn.commit()
    ok, msg, _ = verify_question_bank(central_conn, require_3000=False)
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


def get_ui_snapshot(setter_filter: str = "", topic_filter: str = "", diff_filter: str = "", search: str = "") -> dict:
    init_databases(seed_if_empty=False)
    conn = sqlite3.connect(CENTRAL_DB)
    conn.execute("PRAGMA foreign_keys = ON;")
    ok, msg, issues = verify_question_bank(conn, require_3000=False)

    setters_cnt = conn.execute("SELECT COUNT(*) FROM setters").fetchone()[0]
    centers_cnt = conn.execute("SELECT COUNT(*) FROM centers").fetchone()[0]
    questions_cnt = conn.execute("SELECT COUNT(*) FROM questions").fetchone()[0]
    commits_cnt = conn.execute("SELECT COUNT(*) FROM question_bank_commits").fetchone()[0]

    topic_breakdown = [
        {"topic_id": r[0], "count": r[1]}
        for r in conn.execute(
            "SELECT topic_id, COUNT(*) FROM questions GROUP BY topic_id ORDER BY topic_id"
        ).fetchall()
    ]
    diff_breakdown = {
        r[0]: r[1]
        for r in conn.execute(
            "SELECT difficulty_label, COUNT(*) FROM questions GROUP BY difficulty_label"
        ).fetchall()
    }

    latest_commit = conn.execute(
        "SELECT bank_sha256, created_at FROM question_bank_commits ORDER BY commit_id DESC LIMIT 1"
    ).fetchone()
    live_hash = compute_bank_hash(conn)

    where_clauses = []
    params: list = []
    if setter_filter.strip():
        where_clauses.append("setter_id = ?")
        params.append(int(setter_filter))
    if topic_filter.strip():
        where_clauses.append("topic_id = ?")
        params.append(int(topic_filter))
    if diff_filter.strip():
        where_clauses.append("difficulty_label = ?")
        params.append(diff_filter.strip())
    if search.strip():
        where_clauses.append("(CAST(question_id AS TEXT) LIKE ? OR encrypted_payload LIKE ?)")
        like_pat = f"%{search.strip()}%"
        params.extend([like_pat, like_pat])

    where_sql = ("WHERE " + " AND ".join(where_clauses)) if where_clauses else ""
    filtered_rows = conn.execute(
        f"""
        SELECT question_id, setter_id, topic_id, difficulty_score, difficulty_label,
               encrypted_payload, question_hash, setter_sig
        FROM questions
        {where_sql}
        ORDER BY question_id DESC
        LIMIT 25
        """,
        params,
    ).fetchall()

    setters_list = [
        {"setter_id": r[0], "name": r[1]}
        for r in conn.execute("SELECT setter_id, name FROM setters ORDER BY setter_id ASC").fetchall()
    ]
    conn.close()

    off_conn = sqlite3.connect(OFFLINE_DB)
    bundles_cnt = off_conn.execute("SELECT COUNT(*) FROM local_bundle").fetchone()[0]
    unlock_logs_cnt = off_conn.execute("SELECT COUNT(*) FROM local_unlock_audit").fetchone()[0]
    off_conn.close()

    formatted_rows = []
    for qid, sid, tid, score, lbl, payload, q_hash, sig in filtered_rows:
        row_err = verify_q_row(qid, sid, tid, score, lbl, payload, q_hash, sig)
        formatted_rows.append({
            "question_id": qid,
            "setter_id": sid,
            "topic_id": tid,
            "difficulty_score": round(float(score), 2),
            "difficulty_label": lbl,
            "encrypted_payload": payload,
            "question_hash": q_hash[:16] + "...",
            "valid": row_err is None,
            "issue": row_err or "OK",
        })

    return {
        "verified": ok,
        "message": msg,
        "issues": issues[:10],
        "setters": setters_cnt,
        "setters_list": setters_list,
        "centers": centers_cnt,
        "questions": questions_cnt,
        "commits": commits_cnt,
        "bundles": bundles_cnt,
        "unlock_logs": unlock_logs_cnt,
        "topic_breakdown": topic_breakdown,
        "diff_breakdown": {
            "easy": diff_breakdown.get("easy", 0),
            "med": diff_breakdown.get("med", 0),
            "diff": diff_breakdown.get("diff", 0),
        },
        "committed_hash": latest_commit[0] if latest_commit else "NONE",
        "committed_at": latest_commit[1] if latest_commit else "",
        "live_hash": live_hash,
        "questions_preview": formatted_rows,
    }


def add_evaluator_question(data: dict) -> dict:
    sid = int(data.get("setter_id", 1))
    tid = int(data.get("topic_id", 1))
    lbl = str(data.get("difficulty_label", "easy")).strip().lower()
    if lbl not in DIFFICULTY_SCORES:
        raise ValueError("difficulty_label must be one of: easy, med, diff")
    if not (1 <= tid <= 10):
        raise ValueError("topic_id must be between 1 and 10")

    raw_score = data.get("difficulty_score")
    score = DIFFICULTY_SCORES[lbl] if raw_score in (None, "") else float(raw_score)
    if not (0.0 <= score <= 1.0):
        raise ValueError("difficulty_score must be between 0.0 and 1.0")

    question_stem = str(data.get("question_text", "")).strip()
    option_a = str(data.get("option_a", "")).strip()
    option_b = str(data.get("option_b", "")).strip()
    correct_ans = str(data.get("correct_answer", "")).strip()
    custom_payload = str(data.get("encrypted_payload", "")).strip()

    if custom_payload:
        payload = custom_payload
    else:
        if not question_stem:
            raise ValueError("Enter question text or an encrypted payload")
        parts = [question_stem]
        if option_a or option_b:
            parts.append(f"[A: {option_a} | B: {option_b}]")
        if correct_ans:
            parts.append(f"[Ans: {correct_ans}]")
        payload = " ".join(parts)

    q_hash = compute_q_hash(sid, tid, score, lbl, payload)
    sig = sign_q(sid, q_hash)

    conn = sqlite3.connect(CENTRAL_DB)
    conn.execute("PRAGMA foreign_keys = ON;")
    setter_exists = conn.execute("SELECT 1 FROM setters WHERE setter_id = ?", (sid,)).fetchone()
    if not setter_exists:
        conn.close()
        raise ValueError(f"Setter ID {sid} does not exist")

    cur = conn.execute(
        """
        INSERT INTO questions (
            setter_id, topic_id, difficulty_score, difficulty_label,
            encrypted_payload, question_hash, setter_sig
        ) VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (sid, tid, score, lbl, payload, q_hash, sig),
    )
    new_qid = cur.lastrowid

    if bool(data.get("commit_bank", True)):
        total_q = conn.execute("SELECT COUNT(*) FROM questions").fetchone()[0]
        new_bank_hash = compute_bank_hash(conn)
        conn.execute(
            "INSERT INTO question_bank_commits (total_questions, bank_sha256) VALUES (?, ?)",
            (total_q, new_bank_hash),
        )

    conn.commit()
    conn.close()
    snap = get_ui_snapshot()
    snap["last_action_msg"] = f"Added Question #{new_qid} (Setter {sid}, Topic {tid}, {lbl})."
    return snap


def add_setter_or_center(data: dict) -> dict:
    entity_type = data.get("entity_type")
    conn = sqlite3.connect(CENTRAL_DB)
    conn.execute("PRAGMA foreign_keys = ON;")
    if entity_type == "setter":
        name = str(data.get("setter_name", "")).strip()
        pubkey = str(data.get("public_key", "")).strip() or f"pub_{name.lower().replace(' ', '_')}"
        if not name:
            conn.close()
            raise ValueError("Setter name is required")
        cur = conn.execute("INSERT INTO setters (name, public_key) VALUES (?, ?)", (name, pubkey))
        conn.commit()
        conn.close()
        snap = get_ui_snapshot()
        snap["last_action_msg"] = f"Registered Setter #{cur.lastrowid}: {name}"
        return snap
    elif entity_type == "center":
        cid = str(data.get("center_id", "")).strip()
        cname = str(data.get("center_name", "")).strip()
        pubkey = str(data.get("public_key", "")).strip() or f"pub_{cid.lower()}"
        if not cid or not cname:
            conn.close()
            raise ValueError("Center ID and Center Name are required")
        conn.execute(
            "INSERT INTO centers (center_id, center_name, public_key) VALUES (?, ?, ?)",
            (cid, cname, pubkey),
        )
        conn.commit()
        conn.close()
        snap = get_ui_snapshot()
        snap["last_action_msg"] = f"Registered Exam Center {cid} ({cname})"
        return snap
    conn.close()
    raise ValueError("Invalid entity_type")


def commit_bank_now() -> dict:
    conn = sqlite3.connect(CENTRAL_DB)
    total_q = conn.execute("SELECT COUNT(*) FROM questions").fetchone()[0]
    new_hash = compute_bank_hash(conn)
    conn.execute(
        "INSERT INTO question_bank_commits (total_questions, bank_sha256) VALUES (?, ?)",
        (total_q, new_hash),
    )
    conn.commit()
    conn.close()
    snap = get_ui_snapshot()
    snap["last_action_msg"] = f"Committed new bank SHA-256 over {total_q} questions."
    return snap


def tamper_question_demo(qid: int = 1) -> dict:
    conn = sqlite3.connect(CENTRAL_DB)
    exists = conn.execute("SELECT 1 FROM questions WHERE question_id = ?", (qid,)).fetchone()
    if not exists:
        conn.close()
        raise ValueError(f"Question #{qid} not found")
    conn.execute(
        "UPDATE questions SET encrypted_payload = encrypted_payload || ' [TAMPERED]' WHERE question_id = ?",
        (qid,),
    )
    conn.commit()
    conn.close()
    snap = get_ui_snapshot()
    snap["last_action_msg"] = f"Tampered with Question #{qid} to test hash/signature detection."
    return snap


def reset_fresh_3000() -> dict:
    for fname in (CENTRAL_DB, OFFLINE_DB):
        if os.path.exists(fname):
            os.remove(fname)
    init_databases(seed_if_empty=True)
    snap = get_ui_snapshot()
    snap["last_action_msg"] = "Reset databases and re-seeded clean 3,000 questions."
    return snap


HTML_PAGE = """<!DOCTYPE html>
<html>
<head>
  <meta charset="utf-8" />
  <title>Ghost Paper — Phase 1 Evaluator &amp; Integrity Console</title>
  <style>
    * { box-sizing: border-box; }
    body { font-family: Arial, sans-serif; margin: 20px; background: #0f172a; color: #e2e8f0; }
    h2, h3 { margin: 0 0 10px 0; }
    .cards { display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin-bottom: 16px; }
    .card { background: #1e293b; border: 1px solid #334155; border-radius: 8px; padding: 14px; margin-bottom: 14px; }
    .cards .card { margin-bottom: 0; }
    .num { font-size: 22px; font-weight: bold; color: #38bdf8; margin-top: 4px; }
    .ok { color: #4ade80; } .bad { color: #f87171; } .warn { color: #fbbf24; }
    button { padding: 8px 13px; border: none; border-radius: 6px; font-weight: bold; cursor: pointer; margin-right: 6px; margin-bottom: 4px; }
    .btn-blue { background: #0284c7; color: #fff; }
    .btn-green { background: #16a34a; color: #fff; }
    .btn-red { background: #dc2626; color: #fff; }
    .btn-gray { background: #475569; color: #fff; }
    input, select, textarea { padding: 7px 9px; border-radius: 6px; border: 1px solid #475569; background: #0f172a; color: #f8fafc; font-family: inherit; }
    textarea { width: 100%; min-height: 64px; resize: vertical; }
    .grid-2 { display: grid; grid-template-columns: 1.4fr 1fr; gap: 14px; }
    .form-row { display: grid; grid-template-columns: repeat(4, 1fr); gap: 8px; margin-bottom: 8px; }
    .form-row-2 { display: grid; grid-template-columns: repeat(3, 1fr); gap: 8px; margin-bottom: 8px; }
    label { display: block; font-size: 12px; color: #94a3b8; margin-bottom: 3px; }
    code { color: #93c5fd; word-break: break-all; font-size: 12px; }
    table { width: 100%; border-collapse: collapse; margin-top: 10px; font-size: 13px; }
    th, td { border-bottom: 1px solid #334155; padding: 7px 8px; text-align: left; }
    .badge { padding: 2px 7px; border-radius: 4px; font-size: 11px; font-weight: bold; }
    .badge-ok { background: #14532d; color: #86efac; }
    .badge-bad { background: #7f1d1d; color: #fca5a5; }
    .pill { display: inline-block; background: #0f172a; border: 1px solid #334155; padding: 3px 8px; border-radius: 999px; font-size: 12px; margin: 2px; }
    @media (max-width: 900px) { .cards, .grid-2, .form-row, .form-row-2 { grid-template-columns: 1fr; } }
  </style>
</head>
<body>
  <h2>Ghost Paper — Phase 1 Evaluator &amp; Integrity Console</h2>

  <div class="cards">
    <div class="card"><div>Setters / Centers</div><div class="num" id="sc">-</div></div>
    <div class="card"><div>Questions / Commits</div><div class="num" id="q">-</div></div>
    <div class="card"><div>Difficulty (E / M / D)</div><div class="num" id="diff_stats">-</div></div>
    <div class="card"><div>Integrity Status</div><div class="num" id="ver">-</div></div>
  </div>

  <div class="card">
    <button class="btn-green" onclick="postAct('commit_bank')">Commit Current Bank Hash</button>
    <button class="btn-blue" onclick="postAct('reset_3000')">Reset &amp; Seed 3,000 Qs</button>
    <button class="btn-red" onclick="tamperById()">Tamper Question ID</button>
    <input id="tamper_qid" type="number" min="1" value="1" style="width:80px;" />
    <button class="btn-gray" onclick="refresh()">Refresh</button>
    <div id="banner" class="warn" style="margin-top:8px; font-size:13px;"></div>
    <div style="margin-top:8px; font-size:12px;">
      Committed Bank Hash: <code id="ch">-</code><br/>
      Live Bank Hash&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;: <code id="lh">-</code>
    </div>
    <div id="topics_bar" style="margin-top:8px;"></div>
  </div>

  <div class="grid-2">
    <div class="card">
      <h3>Evaluator Question Entry (Signed &amp; SHA-256 Hashed)</h3>
      <div class="form-row">
        <div>
          <label>Setter ID</label>
          <select id="q_sid"></select>
        </div>
        <div>
          <label>Topic (1–10)</label>
          <input id="q_tid" type="number" min="1" max="10" value="1" />
        </div>
        <div>
          <label>Difficulty Label</label>
          <select id="q_lbl" onchange="syncDiffScore()">
            <option value="easy">easy</option>
            <option value="med">med</option>
            <option value="diff">diff</option>
          </select>
        </div>
        <div>
          <label>Difficulty Score (0–1)</label>
          <input id="q_score" type="number" step="0.05" min="0" max="1" value="0.25" />
        </div>
      </div>

      <div style="margin-bottom:8px;">
        <label>Question Prompt / Statement</label>
        <textarea id="q_text" placeholder="Type the exam question statement here..."></textarea>
      </div>

      <div class="form-row-2">
        <div>
          <label>Option A (optional)</label>
          <input id="q_opt_a" type="text" placeholder="Choice A" style="width:100%;" />
        </div>
        <div>
          <label>Option B (optional)</label>
          <input id="q_opt_b" type="text" placeholder="Choice B" style="width:100%;" />
        </div>
        <div>
          <label>Correct Answer / Key (optional)</label>
          <input id="q_ans" type="text" placeholder="e.g. Option B" style="width:100%;" />
        </div>
      </div>

      <div style="margin-bottom:8px;">
        <label>Direct Encrypted / Custom Payload Override (optional — if filled, used directly)</label>
        <input id="q_payload" type="text" placeholder="Leave blank to auto-format from prompt & options above" style="width:100%;" />
      </div>

      <label style="display:inline-flex; align-items:center; gap:6px; margin-right:12px; color:#e2e8f0;">
        <input id="q_commit" type="checkbox" checked /> Auto-update bank SHA-256 commit after insert
      </label>
      <button class="btn-green" onclick="submitQuestion()">Save Signed Question to DB</button>
    </div>

    <div class="card">
      <h3>Add Setter or Exam Center</h3>
      <div style="margin-bottom:12px;">
        <label>New Setter Name &amp; Public Key</label>
        <div style="display:flex; gap:6px; flex-wrap:wrap;">
          <input id="s_name" type="text" placeholder="e.g. Evaluator_41" style="flex:1; min-width:130px;" />
          <input id="s_pk" type="text" placeholder="pub_key (optional)" style="flex:1; min-width:130px;" />
          <button class="btn-blue" onclick="addSetter()">+ Setter</button>
        </div>
      </div>
      <div>
        <label>New Center ID, Name &amp; Public Key</label>
        <div style="display:flex; gap:6px; flex-wrap:wrap;">
          <input id="c_id" type="text" placeholder="CENTER_501" style="width:115px;" />
          <input id="c_name" type="text" placeholder="Bengaluru Hall 501" style="flex:1; min-width:130px;" />
          <input id="c_pk" type="text" placeholder="pub_key (optional)" style="width:120px;" />
          <button class="btn-blue" onclick="addCenter()">+ Center</button>
        </div>
      </div>
    </div>
  </div>

  <div class="card">
    <h3>Question Bank Inspector &amp; Filter</h3>
    <div style="display:flex; gap:8px; flex-wrap:wrap; margin-bottom:8px;">
      <input id="f_sid" type="number" min="1" placeholder="Filter Setter ID" style="width:130px;" />
      <input id="f_tid" type="number" min="1" max="10" placeholder="Filter Topic 1-10" style="width:140px;" />
      <select id="f_diff">
        <option value="">All Difficulties</option>
        <option value="easy">easy</option>
        <option value="med">med</option>
        <option value="diff">diff</option>
      </select>
      <input id="f_search" type="text" placeholder="Search ID or question text..." style="width:220px;" />
      <button class="btn-blue" onclick="refresh()">Apply Filters</button>
      <button class="btn-gray" onclick="clearFilters()">Clear</button>
    </div>
    <table>
      <thead>
        <tr>
          <th>ID</th><th>Setter</th><th>Topic</th><th>Diff</th><th>Score</th><th>Question / Payload</th><th>SHA-256</th><th>Status</th>
        </tr>
      </thead>
      <tbody id="rows"></tbody>
    </table>
  </div>

<script>
const DEFAULT_SCORES = { easy: 0.25, med: 0.55, diff: 0.85 };
function syncDiffScore() {
  q_score.value = DEFAULT_SCORES[q_lbl.value] ?? 0.55;
}
function render(d) {
  if (d.error) {
    banner.textContent = "Error: " + d.error;
    banner.className = "bad";
    return;
  }
  sc.textContent = d.setters + " / " + d.centers;
  q.textContent = d.questions + " / " + d.commits;
  diff_stats.textContent = `${d.diff_breakdown.easy} / ${d.diff_breakdown.med} / ${d.diff_breakdown.diff}`;
  ver.textContent = d.verified ? "VERIFIED" : "FAILED";
  ver.className = "num " + (d.verified ? "ok" : "bad");
  banner.textContent = d.last_action_msg || d.message;
  banner.className = d.verified ? "ok" : "bad";
  ch.textContent = d.committed_hash;
  lh.textContent = d.live_hash;

  const curSid = q_sid.value;
  q_sid.innerHTML = d.setters_list.map(s => `<option value="${s.setter_id}">#${s.setter_id} (${s.name})</option>`).join("");
  if (curSid) q_sid.value = curSid;

  topics_bar.innerHTML = "Topics: " + d.topic_breakdown.map(t => `<span class="pill">T${t.topic_id}: <b>${t.count}</b></span>`).join("");

  rows.innerHTML = d.questions_preview.map(r => `
    <tr>
      <td>${r.question_id}</td>
      <td>${r.setter_id}</td>
      <td>${r.topic_id}</td>
      <td>${r.difficulty_label}</td>
      <td>${r.difficulty_score}</td>
      <td>${escapeHtml(r.encrypted_payload)}</td>
      <td><code>${r.question_hash}</code></td>
      <td><span class="badge ${r.valid ? "badge-ok" : "badge-bad"}" title="${escapeHtml(r.issue)}">${r.valid ? "VALID" : "TAMPERED"}</span></td>
    </tr>
  `).join("");
}
function escapeHtml(s) {
  return String(s).replace(/[&<>"']/g, m => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[m]));
}
async function refresh() {
  const qs = new URLSearchParams({
    setter_id: f_sid.value,
    topic_id: f_tid.value,
    diff: f_diff.value,
    search: f_search.value
  });
  render(await (await fetch("/api/state?" + qs.toString())).json());
}
async function postAct(action, extra={}) {
  const res = await fetch("/api/action", {
    method: "POST",
    headers: {"Content-Type": "application/json"},
    body: JSON.stringify({action, ...extra})
  });
  render(await res.json());
}
function submitQuestion() {
  postAct("add_question", {
    setter_id: Number(q_sid.value),
    topic_id: Number(q_tid.value),
    difficulty_label: q_lbl.value,
    difficulty_score: Number(q_score.value),
    question_text: q_text.value,
    option_a: q_opt_a.value,
    option_b: q_opt_b.value,
    correct_answer: q_ans.value,
    encrypted_payload: q_payload.value,
    commit_bank: q_commit.checked
  });
}
function addSetter() {
  postAct("add_entity", {
    entity_type: "setter",
    setter_name: s_name.value,
    public_key: s_pk.value
  });
}
function addCenter() {
  postAct("add_entity", {
    entity_type: "center",
    center_id: c_id.value,
    center_name: c_name.value,
    public_key: c_pk.value
  });
}
function tamperById() {
  postAct("tamper", { question_id: Number(tamper_qid.value || 1) });
}
function clearFilters() {
  f_sid.value = ""; f_tid.value = ""; f_diff.value = ""; f_search.value = "";
  refresh();
}
refresh();
</script>
</body>
</html>
"""


class Phase1UIHandler(BaseHTTPRequestHandler):
    def _send(self, code: int, ctype: str, body: bytes):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path.startswith("/api/state"):
            from urllib.parse import parse_qs, urlparse
            q = parse_qs(urlparse(self.path).query)
            state = get_ui_snapshot(
                setter_filter=q.get("setter_id", [""])[0],
                topic_filter=q.get("topic_id", [""])[0],
                diff_filter=q.get("diff", [""])[0],
                search=q.get("search", [""])[0],
            )
            self._send(200, "application/json", json.dumps(state).encode())
        else:
            self._send(200, "text/html; charset=utf-8", HTML_PAGE.encode())

    def do_POST(self):
        if self.path != "/api/action":
            self._send(404, "application/json", b'{"error":"not found"}')
            return
        try:
            size = int(self.headers.get("Content-Length", "0"))
            data = json.loads(self.rfile.read(size) or b"{}")
            action = data.get("action")
            if action == "add_question":
                state = add_evaluator_question(data)
            elif action == "add_entity":
                state = add_setter_or_center(data)
            elif action == "commit_bank":
                state = commit_bank_now()
            elif action == "tamper":
                state = tamper_question_demo(int(data.get("question_id", 1)))
            elif action == "reset_3000":
                state = reset_fresh_3000()
            else:
                state = get_ui_snapshot()
            self._send(200, "application/json", json.dumps(state).encode())
        except Exception as exc:
            self._send(400, "application/json", json.dumps({"error": str(exc)}).encode())

    def log_message(self, format, *args):
        return


if __name__ == "__main__":
    init_databases(seed_if_empty=True)
    server = ReusableHTTPServer(("127.0.0.1", 8051), Phase1UIHandler)
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    print("[Phase 1 UI] Running at http://127.0.0.1:8051 (press Ctrl+C to stop)")
    try:
        threading.Event().wait()
    except KeyboardInterrupt:
        server.shutdown()
        print("\n[Phase 1 UI] Stopped.")