import json, sqlite3, hashlib, hmac, struct, time
from http.server import BaseHTTPRequestHandler, HTTPServer
from phase3 import split_secret_3_of_5, recover_secret_from_3_shares
from phase4 import attribute_leak

MASTER_SEED = hashlib.sha256(b"GHOST_PAPER_ASTRA_2026_MASTER_SEED").digest()[:16]
AUTH_SECRET = hashlib.sha256(b"GHOST_PAPER_ASTRA_2026_AUTH_KEY").digest()
SHARES =split_secret_3_of_5 (MASTER_SEED)

def unlock(cid, pin, tok_hex, blob):
    if pin != f"PIN-{cid}": raise PermissionError("Invalid Center PIN!")
    tok = bytes.fromhex(tok_hex)
    header, sig = tok[:24], tok[24:]
    if not hmac.compare_digest(sig, hmac.new(AUTH_SECRET, header, hashlib.sha256).digest()):
        raise PermissionError("Forged Token Signature!")
    seed, _ = struct.unpack(">16sQ", header)
    key = hmac.new(seed, cid.encode(), hashlib.sha256).digest()
    nonce, mac, ct = blob[:12], blob[12:44], blob[44:]
    if not hmac.compare_digest(mac, hmac.new(key, nonce + cid.encode() + ct, hashlib.sha256).digest()):
        raise PermissionError("Key does not match this Center ID!")
    ks = b"".join(hashlib.sha256(key + nonce + i.to_bytes(4, "big")).digest() for i in range(len(ct)//32 + 1))
    return bytes(a ^ b for a, b in zip(ct, ks[:len(ct)])).decode("utf-8")

class Handler(BaseHTTPRequestHandler):
    def send_json(self, data):
        self.send_response(200); self.send_header("Content-Type", "application/json"); self.end_headers()
        self.wfile.write(json.dumps(data).encode())

    def do_GET(self):
        fname = "style.css" if self.path == "/style.css" else "index.html"
        ctype = "text/css" if fname == "style.css" else "text/html"
        if self.path == "/api/stats":
            c = sqlite3.connect("central_exam.db")
            res = {"setters": c.execute("SELECT COUNT(*) FROM setters").fetchone()[0],
                   "questions": c.execute("SELECT COUNT(*) FROM questions").fetchone()[0],
                   "centers": c.execute("SELECT COUNT(*) FROM centers").fetchone()[0]}
            c.close(); return self.send_json(res)
        with open(fname, "rb") as f:
            self.send_response(200); self.send_header("Content-Type", ctype); self.end_headers()
            self.wfile.write(f.read())

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))))
        if self.path == "/api/inspect":
            c = sqlite3.connect("central_exam.db")
            row = c.execute("SELECT question_ids_json, paper_merkle_leaf FROM paper_assignments WHERE center_id=?", (body["center_id"],)).fetchone()
            c.close()
            return self.send_json({"center_id": body["center_id"], "total_questions": len(json.loads(row[0])), "merkle_leaf": row[1]} if row else {"error": "Center not found"})
        if self.path == "/api/release":
            if len(body["indices"]) < 3: return self.send_json({"error": "Need at least 3 trustees!"})
            seed = recover_secret_from_3_shares([SHARES[i] for i in body["indices"][:3]])
            hdr = struct.pack(">16sQ", seed, int(time.time()))
            tok = hdr + hmac.new(AUTH_SECRET, hdr, hashlib.sha256).digest()
            return self.send_json({"byte_size": len(tok), "timestamp": int(time.time()), "hex_token": tok.hex()})
        if self.path == "/api/unlock":
            try:
                c = sqlite3.connect("offline_center.db")
                row = c.execute("SELECT encrypted_paper, merkle_proof FROM local_bundle WHERE center_id=?", (body["center_id"],)).fetchone()
                c.close()
                txt = unlock(body["center_id"], body["pin"], body["hex_token"], row[0])
                return self.send_json({"merkle_proof": row[1], "sample_lines": txt.splitlines()[:8]})
            except Exception as e: return self.send_json({"error": str(e)})
        if self.path == "/api/forensics":
            c = sqlite3.connect("central_exam.db")
            qb = dict(c.execute("SELECT question_id, encrypted_payload FROM questions").fetchall())
            ca = {k: set(json.loads(v)) for k, v in c.execute("SELECT center_id, question_ids_json FROM paper_assignments").fetchall()}
            c.close()
            return self.send_json(attribute_leak(body["lines"], qb, ca))

if __name__ == "__main__":
    print("Running at http://127.0.0.1:8000")
    HTTPServer(("127.0.0.1", 8000), Handler).serve_forever()
