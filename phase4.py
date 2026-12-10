import json
import sqlite3

CENTRAL_DB = "central_exam.db"


def load_bank_and_variants(conn: sqlite3.Connection) -> tuple[dict[int, dict], list[dict]]:
    q_rows = conn.execute("""
        SELECT question_id, setter_id, topic_id, difficulty_label, question_hash
        FROM questions
    """).fetchall()
    bank = {
        r[0]: {
            "question_id": r[0],
            "setter_id": r[1],
            "topic_id": r[2],
            "difficulty_label": r[3],
            "question_hash": r[4],
        }
        for r in q_rows
    }

    a_rows = conn.execute("""
        SELECT assignment_id, center_id, question_ids_json, watermark_seed, paper_merkle_leaf
        FROM paper_assignments
        ORDER BY assignment_id ASC
    """).fetchall()
    variants = []
    for aid, cid, qids_json, wm, leaf in a_rows:
        qids = json.loads(qids_json)
        variants.append({
            "variant_id": aid,
            "center_id": cid,
            "watermark_seed": wm,
            "paper_merkle_leaf": leaf,
            "question_ids": qids,
            "question_set": set(qids),
        })
    return bank, variants


def attribute_leak(
    leaked_items: list[dict],
    bank: dict[int, dict],
    variants: list[dict],
    top_k: int = 5,
) -> dict:
    """
    Each item in leaked_items can look like:
      {"question_id": 15, "status": "exact"}      # or "altered" or "fabricated"
    """
    exact_qids: list[int] = []
    altered_qids: list[int] = []
    fabricated_count = 0

    for item in leaked_items:
        status = item.get("status", "exact")
        qid = item.get("question_id")
        if status == "fabricated" or qid not in bank:
            fabricated_count += 1
        elif status == "altered":
            altered_qids.append(qid)
        else:
            exact_qids.append(qid)

    evidence_qids = set(exact_qids) | set(altered_qids)
    total_items = len(leaked_items)

    candidates = []
    for v in variants:
        exact_hits = len(set(exact_qids) & v["question_set"])
        altered_hits = len(set(altered_qids) & v["question_set"])
        total_hits = exact_hits + altered_hits
        if total_hits > 0:
            coverage = total_hits / max(1, len(evidence_qids))
            candidates.append({
                "variant_id": v["variant_id"],
                "center_id": v["center_id"],
                "exact_matches": exact_hits,
                "altered_matches": altered_hits,
                "total_hits": total_hits,
                "evidence_coverage": round(coverage, 4),
            })

    candidates.sort(
        key=lambda c: (-c["total_hits"], -c["exact_matches"], c["variant_id"])
    )

    top_hits = candidates[0]["total_hits"] if candidates else 0
    competing = [c for c in candidates if c["total_hits"] >= max(1, int(0.8 * top_hits))]
    mixed_source = len(competing) > 1 or (
        len(candidates) > 1 and candidates[0]["evidence_coverage"] < 0.75
    )

    # Uncertainty factors (0.0 = lowest uncertainty, 1.0 = highest uncertainty)
    small_sample_factor = 1.0 - min(1.0, len(evidence_qids) / 15.0)
    noise_factor = (len(altered_qids) + fabricated_count) / max(1, total_items)
    ambiguity_factor = min(1.0, max(0, len(competing) - 1) * 0.35)
    no_match_factor = 1.0 if not candidates else 0.0

    uncertainty = min(
        1.0,
        round(
            0.35 * small_sample_factor
            + 0.30 * noise_factor
            + 0.25 * ambiguity_factor
            + 0.10 * no_match_factor,
            4,
        ),
    )
    confidence = round(1.0 - uncertainty, 4)

    return {
        "counts": {
            "total_leaked_items": total_items,
            "exact_matches": len(exact_qids),
            "altered_items": len(altered_qids),
            "fabricated_items": fabricated_count,
        },
        "mixed_source_detected": mixed_source,
        "confidence_score": confidence,
        "uncertainty_score": uncertainty,
        "candidates": candidates[:top_k],
    }


if __name__ == "__main__":
    conn = sqlite3.connect(CENTRAL_DB)
    conn.execute("PRAGMA foreign_keys = ON;")
    bank, variants = load_bank_and_variants(conn)
    conn.close()

    if not variants:
        print("No rows found in paper_assignments yet. Run stage 2 first.")
    else:
        v1 = variants[0]["question_ids"]
        v2 = variants[1]["question_ids"] if len(variants) > 1 else v1

        partial_leak = [{"question_id": qid, "status": "exact"} for qid in v1[:12]]
        mixed_leak = (
            [{"question_id": qid, "status": "exact"} for qid in v1[:4]]
            + [{"question_id": qid, "status": "exact"} for qid in v2[:4]]
            + [{"question_id": v1[4], "status": "altered"}, {"question_id": 999999, "status": "fabricated"}]
        )

        print("Partial Leak Report:\n", json.dumps(attribute_leak(partial_leak, bank, variants), indent=2))
        print("Mixed/Altered Leak Report:\n", json.dumps(attribute_leak(mixed_leak, bank, variants), indent=2))