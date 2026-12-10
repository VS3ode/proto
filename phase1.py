import hashlib
import hmac
import json
import sqlite3
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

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


def get_ui_snapshot() -> dict:
    init_databases()
    conn = sqlite3.connect(CENTRAL_DB)
    conn.execute("PRAGMA foreign_keys = ON;")
    ok, msg = verify_question_bank(conn)
    setters_cnt = conn.execute("SELECT COUNT(*) FROM setters").fetchone()[0]
    centers_cnt = conn.execute("SELECT COUNT(*) FROM centers").fetchone()[0]
    questions_cnt = conn.execute("SELECT COUNT(*) FROM questions").fetchone()[0]
    commits_cnt = conn.execute("SELECT COUNT(*) FROM question_bank_commits").fetchone()[0]
    latest_commit = conn.execute(
        "SELECT bank_sha256 FROM question_bank_commits ORDER BY commit_id DESC LIMIT 1"
    ).fetchone()
    live_hash = compute_bank_hash(conn)
    sample_questions = conn.execute(
        """
        SELECT question_id, setter_id, topic_id, difficulty_label, encrypted_payload, question_hash
        FROM questions ORDER BY question_id ASC LIMIT 8
        """
    ).fetchall()
    conn.close()

    off_conn = sqlite3.connect(OFFLINE_DB)
    bundles_cnt = off_conn.execute("SELECT COUNT(*) FROM local_bundle").fetchone()[0]
    unlock_logs_cnt = off_conn.execute("SELECT COUNT(*) FROM local_unlock_audit").fetchone()[0]
    off_conn.close()

    return {
        "verified": ok,
        "message": msg,
        "setters": setters_cnt,
        "centers": centers_cnt,
        "questions": questions_cnt,
        "commits": commits_cnt,
        "bundles": bundles_cnt,
        "unlock_logs": unlock_logs_cnt,
        "committed_hash": latest_commit[0] if latest_commit else "NONE",
        "live_hash": live_hash,
        "questions_preview": [
            {
                "question_id": r[0],
                "setter_id": r[1],
                "topic_id": r[2],
                "difficulty_label": r[3],
                "encrypted_payload": r[4],
                "question_hash": r[5][:16] + "...",
            }
            for r in sample_questions
        ],
    }


def tamper_q1_demo() -> dict:
    conn = sqlite3.connect(CENTRAL_DB)
    conn.execute(
        "UPDATE questions SET encrypted_payload = encrypted_payload || ' [TAMPERED]' WHERE question_id = 1"
    )
    conn.commit()
    conn.close()
    return get_ui_snapshot()


HTML_PAGE = """<!DOCTYPE html>
<html>
<head>
  <meta charset="utf-8" />
  <title>Ghost Paper — Phase 1 UI</title>
  <style>
    body { font-family: Arial, sans-serif; margin: 24px; background: #0f172a; color: #e2e8f0; }
    .cards { display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin-bottom: 16px; }
    .card { background: #1e293b; border: 1px solid #334155; border-radius: 8px; padding: 14px; }
    .num { font-size: 22px; font-weight: bold; color: #38bdf8; margin-top: 4px; }
    button { padding: 8px 14px; border: none; border-radius: 6px; font-weight: bold; cursor: pointer; margin-right: 8px; }
    .btn-blue { background: #0284c7; color: #fff; }
    .btn-red { background: #dc2626; color: #fff; }
    .btn-gray { background: #475569; color: #fff; }
    .ok { color: #4ade80; } .bad { color: #f87171; }
    code { color: #93c5fd; word-break: break-all; }
    table { width: 100%; border-collapse: collapse; margin-top: 10px; font-size: 13px; }
    th, td { border-bottom: 1px solid #334155; padding: 8px; text-align: left; }
  </style>
</head>
<body>
  <h2>Ghost Paper — Phase 1 Database &amp; Integrity UI</h2>
  <div class="cards">
    <div class="card"><div>Setters / Centers</div><div class="num" id="sc">-</div></div>
    <div class="card"><div>Questions (3,000 target)</div><div class="num" id="q">-</div></div>
    <div class="card"><div>Offline Bundles / Logs</div><div class="num" id="off">-</div></div>
    <div class="card"><div>Verification Status</div><div class="num" id="ver">-</div></div>
  </div>
  <div class="card" style="margin-bottom:16px;">
    <button class="btn-blue" onclick="postAct('init')">Init / Verify DBs</button>
    <button class="btn-red" onclick="postAct('tamper')">Tamper Q#1</button>
    <button class="btn-gray" onclick="refresh()">Refresh</button>
    <p id="msg" style="margin:10px 0 6px;"></p>
    <div style="font-size:13px;">
      Committed Bank Hash: <code id="ch">-</code><br/>
      Live Bank Hash&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;: <code id="lh">-</code>
    </div>
  </div>
  <div class="card">
    <h3>Sample Questions (First 8)</h3>
    <table>
      <thead><tr><th>ID</th><th>Setter</th><th>Topic</th><th>Diff</th><th>Payload</th><th>SHA-256</th></tr></thead>
      <tbody id="rows"></tbody>
    </table>
  </div>
<script>
function render(d) {
  sc.textContent = d.setters + " / " + d.centers;
  q.textContent = d.questions + " (" + d.commits + " commits)";
  off.textContent = d.bundles + " / " + d.unlock_logs;
  ver.textContent = d.verified ? "VERIFIED" : "FAILED";
  ver.className = "num " + (d.verified ? "ok" : "bad");
  msg.textContent = d.message;
  ch.textContent = d.committed_hash;
  lh.textContent = d.live_hash;
  rows.innerHTML = d.questions_preview.map(r =>
    `<tr><td>${r.question_id}</td><td>${r.setter_id}</td><td>${r.topic_id}</td><td>${r.difficulty_label}</td><td>${r.encrypted_payload}</td><td><code>${r.question_hash}</code></td></tr>`
  ).join("");
}
async function refresh() { render(await (await fetch("/api/state")).json()); }
async function postAct(action) {
  render(await (await fetch("/api/action", {
    method: "POST",
    headers: {"Content-Type": "application/json"},
    body: JSON.stringify({action})
  })).json());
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
        if self.path == "/api/state":
            self._send(200, "application/json", json.dumps(get_ui_snapshot()).encode())
        else:
            self._send(200, "text/html; charset=utf-8", HTML_PAGE.encode())

    def do_POST(self):
        if self.path != "/api/action":
            self._send(404, "application/json", b'{"error":"not found"}')
            return
        size = int(self.headers.get("Content-Length", "0"))
        data = json.loads(self.rfile.read(size) or b"{}")
        state = tamper_q1_demo() if data.get("action") == "tamper" else get_ui_snapshot()
        self._send(200, "application/json", json.dumps(state).encode())

    def log_message(self, format, *args):
        return


if __name__ == "__main__":
    init_databases()
    server = HTTPServer(("127.0.0.1", 8051), Phase1UIHandler)
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    print("[Phase 1 UI] Running at http://127.0.0.1:8051 (press Ctrl+C to stop)")
    try:
        threading.Event().wait()
    except KeyboardInterrupt:
        server.shutdown()
        print("\n[Phase 1 UI] Stopped.")