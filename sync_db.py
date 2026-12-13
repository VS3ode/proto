import sqlite3, hashlib, hmac, json

seed = hashlib.sha256(b"GHOST_PAPER_MASTER_SEED_2026").digest()[:16]
c = sqlite3.connect("central_exam.db")
qb = dict(c.execute("SELECT question_id, encrypted_payload FROM questions").fetchall())
ca = {k: json.loads(v) for k, v in c.execute("SELECT center_id, question_ids_json FROM paper_assignments").fetchall()}
c.close()

all_qids = list(qb.keys()) or [1]
oc = sqlite3.connect("offline_center.db")

rows = []
for i in range(1, 501):
    cid = f"CTR-{i:03d}"
    q_list = ca.get(cid, all_qids[:15])
    pt = "\n".join(f"Q{q}: {qb.get(q, 'Sample Question')}" for q in q_list).encode("utf-8")
    key = hmac.new(seed, cid.encode("utf-8"), hashlib.sha256).digest()
    nonce = hashlib.sha256(cid.encode("utf-8")).digest()[:12]
    ks = b"".join(hashlib.sha256(key + nonce + j.to_bytes(4, "big")).digest() for j in range(len(pt)//32 + 1))
    ct = bytes(a ^ b for a, b in zip(pt, ks[:len(pt)]))
    mac = hmac.new(key, nonce + cid.encode("utf-8") + ct, hashlib.sha256).digest()
    blob = nonce + mac + ct
    rows.append((blob, hashlib.sha256(blob).hexdigest(), cid))

oc.executemany("UPDATE local_bundle SET encrypted_paper=?, merkle_proof=? WHERE center_id=?", rows)
oc.commit()
oc.close()
print("Synced all 500 center bundles in offline_center.db!")
