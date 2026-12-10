import difflib
import hashlib
import json
import sqlite3

CENTRAL_DB = "central_exam.db"
ZW_ZERO = "\u200b"
ZW_ONE = "\u200c"


def extract_watermark(text: str) -> str | None:
    bits = "".join("1" if ch == ZW_ONE else "0" for ch in text if ch in (ZW_ZERO, ZW_ONE))
    if len(bits) < 8:
        return None
    chars = [chr(int(bits[i : i + 8], 2)) for i in range(0, len(bits) - (len(bits) % 8), 8)]
    decoded = "".join(chars)
    return decoded if "CENTER_" in decoded else None


def strip_watermark(text: str) -> str:
    return text.replace(ZW_ZERO, "").replace(ZW_ONE, "").strip()


def load_forensic_index(db_path: str = CENTRAL_DB) -> tuple[dict[int, dict], list[dict]]:
    conn = sqlite3.connect(db_path)
    q_bank = {
        int(qid): {"text": str(payload), "question_hash": str(qhash)}
        for qid, payload, qhash in conn.execute(
            "SELECT question_id, encrypted_payload, question_hash FROM questions"
        ).fetchall()
    }
    variants = []
    for aid, cid, qids_json, wm_seed, merkle_leaf in conn.execute(
        """
        SELECT assignment_id, center_id, question_ids_json, watermark_seed, paper_merkle_leaf
        FROM paper_assignments ORDER BY assignment_id ASC
        """
    ).fetchall():
        qids = json.loads(qids_json)
        variants.append(
            {
                "variant_id": aid,
                "center_id": cid,
                "watermark_seed": wm_seed,
                "paper_merkle_leaf": merkle_leaf,
                "question_set": set(qids),
            }
        )
    conn.close()
    return q_bank, variants


def classify_leaked_items(
    leaked_items: list[str],
    q_bank: dict[int, dict],
    exact_threshold: float = 0.95,
    altered_threshold: float = 0.60,
) -> dict:
    exact_qids, altered_qids, unverified_items = [], [], []
    watermarks = set()

    for raw in leaked_items:
        wm = extract_watermark(raw)
        if wm:
            watermarks.add(wm)

        clean = strip_watermark(raw).lower()
        if not clean:
            continue

        best_qid, best_score = None, 0.0
        for qid, meta in q_bank.items():
            score = difflib.SequenceMatcher(None, clean, meta["text"].lower()).ratio()
            if score > best_score:
                best_score, best_qid = score, qid

        if best_score >= exact_threshold and best_qid is not None:
            exact_qids.append(best_qid)
        elif best_score >= altered_threshold and best_qid is not None:
            altered_qids.append(best_qid)
        else:
            unverified_items.append(strip_watermark(raw)[:60])

    return {
        "watermarks": sorted(watermarks),
        "exact_qids": exact_qids,
        "altered_qids": altered_qids,
        "unverified_items": unverified_items,
    }


def analyze_leak(leaked_items: list[str], db_path: str = CENTRAL_DB, top_k: int = 5) -> dict:
    q_bank, variants = load_forensic_index(db_path)
    if not variants:
        return {"error": "No paper_assignments found. Run Phase 1 and Phase 2 first."}

    classified = classify_leaked_items(leaked_items, q_bank)
    exact_set = set(classified["exact_qids"])
    altered_set = set(classified["altered_qids"])
    evidence_set = exact_set | altered_set
    total_items = len(leaked_items)

    if not evidence_set:
        return {
            "verdict": "UNVERIFIED / FABRICATED LEAK",
            "watermarks_detected": classified["watermarks"],
            "counts": {
                "total_submitted": total_items,
                "exact_matches": 0,
                "altered_matches": 0,
                "fabricated_or_unverified": len(classified["unverified_items"]),
            },
            "confidence_score": 0.0,
            "uncertainty_score": 1.0,
            "explanation": "No leaked items matched the verified question bank.",
            "candidates": [],
        }

    candidates = []
    for v in variants:
        exact_hits = len(exact_set & v["question_set"])
        altered_hits = len(altered_set & v["question_set"])
        total_hits = exact_hits + altered_hits
        if total_hits > 0:
            coverage = total_hits / len(evidence_set)
            wm_hit = v["center_id"] in classified["watermarks"]
            candidates.append(
                {
                    "variant_id": v["variant_id"],
                    "center_id": v["center_id"],
                    "bundle_hash_prefix": v["paper_merkle_leaf"][:12],
                    "exact_matches": exact_hits,
                    "altered_matches": altered_hits,
                    "total_hits": total_hits,
                    "evidence_coverage": round(coverage, 4),
                    "watermark_match": wm_hit,
                    "_rank_score": coverage + (1.5 if wm_hit else 0.0),
                }
            )

    candidates.sort(key=lambda c: (-c["_rank_score"], -c["total_hits"], c["variant_id"]))
    top_hits = candidates[0]["total_hits"]
    competing = [c for c in candidates if c["total_hits"] >= max(1, int(0.8 * top_hits))]
    is_mixed = (
        len(classified["watermarks"]) > 1
        or candidates[0]["evidence_coverage"] < 0.75
        or len(competing) > 1
    )

    # Explicit uncertainty calculation (capped so it never claims 100% certainty)
    sample_factor = 1.0 - min(1.0, len(evidence_set) / 15.0)
    alteration_noise = (len(altered_set) + len(classified["unverified_items"])) / max(1, total_items)
    overlap_ambiguity = min(1.0, max(0, len(competing) - 1) * 0.35)

    uncertainty = min(0.99, round(0.35 * sample_factor + 0.30 * alteration_noise + 0.35 * overlap_ambiguity, 4))
    if len(classified["watermarks"]) == 1 and candidates[0]["watermark_match"] and not is_mixed:
        uncertainty = max(0.02, round(uncertainty * 0.35, 4))
    confidence = round(1.0 - uncertainty, 4)

    for c in candidates:
        c.pop("_rank_score", None)

    return {
        "verdict": "MIXED-SOURCE / MULTI-CENTER LEAK" if is_mixed else "SINGLE-SOURCE LEAK",
        "watermarks_detected": classified["watermarks"],
        "counts": {
            "total_submitted": total_items,
            "exact_matches": len(exact_set),
            "altered_matches": len(altered_set),
            "fabricated_or_unverified": len(classified["unverified_items"]),
        },
        "confidence_score": confidence,
        "uncertainty_score": uncertainty,
        "uncertainty_breakdown": {
            "sample_size_uncertainty": round(sample_factor, 3),
            "alteration_and_fabrication_noise": round(alteration_noise, 3),
            "cross_variant_overlap_ambiguity": round(overlap_ambiguity, 3),
        },
        "candidates": candidates[:top_k],
    }


if __name__ == "__main__":
    print("--- PHASE 6: LEAK ATTRIBUTION & UNCERTAINTY REPORTING ---\n")
    q_bank, variants = load_forensic_index(CENTRAL_DB)
    if not variants:
        print("Run Phase 1 and Phase 2 first to populate central_exam.db.")
    else:
        v1_qids = list(variants[0]["question_set"])
        v2_qids = list(variants[1]["question_set"])

        # Simulate a mixed-source + altered + fabricated leak snippet
        leaked_snippet = [
            q_bank[v1_qids[0]]["text"],
            q_bank[v1_qids[1]]["text"],
            q_bank[v2_qids[0]]["text"],
            q_bank[v1_qids[2]]["text"].replace("Solve core engineering", "Explain basic engineering"),
            "Who won the 2011 Cricket World Cup?",
        ]
        report = analyze_leak(leaked_snippet)
        print(json.dumps(report, indent=2))