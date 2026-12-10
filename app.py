import json, sqlite3, hashlib, hmac, struct, time, math, re, difflib
from http.server import BaseHTTPRequestHandler, HTTPServer
from phase3 import split_secret_3_of_5, recover_secret_from_3_shares

MASTER_SEED = hashlib.sha256(b"GHOST_PAPER_ASTRA_2026_MASTER_SEED").digest()[:16]
AUTH_SECRET = hashlib.sha256(b"GHOST_PAPER_ASTRA_2026_AUTH_KEY").digest()
SHARES = split_secret_3_of_5(MASTER_SEED)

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

def fast_forensics(lines):
    full = "\n".join(lines)
    bits = "".join("1" if ch == "\u200c" else "0" for ch in full if ch in ("\u200b", "\u200c"))
    wm = "".join(chr(int(bits[i:i+8], 2)) for i in range(0, len(bits) - (len(bits) % 8), 8))
    wm = wm if "CTR-" in wm else None

    c = sqlite3.connect("central_exam.db")
    qb = dict(c.execute("SELECT question_id, encrypted_payload FROM questions").fetchall())
    ca = {k: set(json.loads(v)) for k, v in c.execute("SELECT center_id, question_ids_json FROM paper_assignments").fetchall()}
    c.close()

    matched, fake = set(), 0
    for line in lines:
        clean = re.sub(r"^\d+\.\s*", "", line.replace("\u200b", "").replace("\u200c", "").strip())
        if not clean: continue
        m = re.match(r"^Q(\d+)\b", clean)
        if m and int(m.group(1)) in qb:
            matched.add(int(m.group(1)))
        else:
            best_q, best_s = None, 0.0
            for qid, txt in list(qb.items())[:500]:
                s = difflib.SequenceMatcher(None, clean.lower(), txt.lower()).ratio()
                if s > best_s: best_s, best_q = s, qid
            if best_s >= 0.60: matched.add(best_q)
            else: fake += 1

    if not matched:
        return {"verdict": "FABRICATED / NO MATCH", "watermark_detected": wm, "fabricated_filtered": fake, "uncertainty_percent": 100.0, "top_suspects": []}

    scores = {}
    for cid, qids in ca.items():
        ov = len(matched.intersection(qids))
        if ov > 0:
            scores[cid] = ((ov / len(matched)) ** 2 + (2.5 if wm == cid else 0.0), ov)

    tot = sum(w for w, _ in scores.values())
    top = [{"center_id": cid, "overlap": f"{ov}/{len(matched)}", "probability_percent": round((w/tot)*100, 2)}
           for cid, (w, ov) in sorted(scores.items(), key=lambda x: x[1][0], reverse=True)[:5]]

    mixed = int(top[0]["overlap"].split("/")[0]) < len(matched)
    unc = math.exp(-0.45 * len(matched)) * 100
    if mixed: unc = min(95.0, unc + 25.0)
    if wm and top[0]["center_id"] == wm: unc = max(1.2, unc * 0.25)

    return {"verdict": "MIXED-SOURCE COLLUSION" if mixed else "SINGLE-SOURCE LEAK", "watermark_detected": wm,
            "matched_questions": len(matched), "fabricated_filtered": fake, "uncertainty_percent": round(unc, 2), "top_suspects": top}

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
            return self.send_json(fast_forensics(body["lines"]))

if __name__ == "__main__":
    print("Running at http://127.0.0.1:8000")
    HTTPServer(("127.0.0.1", 8000), Handler).serve_forever()
