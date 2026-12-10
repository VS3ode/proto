import difflib
import json
import math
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


def load_exam_data(db_path: str = CENTRAL_DB) -> tuple[dict[int, str], dict[str, set[int]]]:
    conn = sqlite3.connect(db_path)
    q_bank = {
        int(qid): str(payload)
        for qid, payload in conn.execute("SELECT question_id, encrypted_payload FROM questions").fetchall()
    }
    assignments = {
        str(cid): set(json.loads(qids_json))
        for cid, qids_json in conn.execute(
            "SELECT center_id, question_ids_json FROM paper_assignments"
        ).fetchall()
    }
    conn.close()
    return q_bank, assignments


def match_leaked_fragments(
    leaked_lines: list[str],
    q_bank: dict[int, str],
    exact_threshold: float = 0.95,
    altered_threshold: float = 0.60,
) -> dict:
    exact_qids, altered_qids = [], []
    fabricated_count = 0

    for line in leaked_lines:
        clean_line = strip_watermark(line).lower()
        if not clean_line:
            continue
        best_qid, best_score = None, 0.0
        for qid, orig_text in q_bank.items():
            score = difflib.SequenceMatcher(None, clean_line, orig_text.lower()).ratio()
            if score > best_score:
                best_score, best_qid = score, qid

        if best_score >= exact_threshold and best_qid is not None:
            exact_qids.append(best_qid)
        elif best_score >= altered_threshold and best_qid is not None:
            altered_qids.append(best_qid)
        else:
            fabricated_count += 1

    return {
        "exact_qids": exact_qids,
        "altered_qids": altered_qids,
        "fabricated_count": fabricated_count,
    }


def attribute_leak(leaked_lines: list[str], db_path: str = CENTRAL_DB, top_k: int = 5) -> dict:
    q_bank, assignments = load_exam_data(db_path)
    if not assignments:
        return {"error": "No paper_assignments found. Run Phase 1 and Phase 2 first."}

    watermarks_found = list({wm for line in leaked_lines if (wm := extract_watermark(line))})
    matches = match_leaked_fragments(leaked_lines, q_bank)
    exact_set = set(matches["exact_qids"])
    altered_set = set(matches["altered_qids"])
    evidence_set = exact_set | altered_set
    total_items = len(leaked_lines)

    if not evidence_set:
        return {
            "verdict": "INCONCLUSIVE / ALL ITEMS FABRICATED",
            "watermarks_detected": watermarks_found,
            "counts": {"total": total_items, "exact": 0, "altered": 0, "fabricated": matches["fabricated_count"]},
            "confidence_score": 0.0,
            "uncertainty_score": 1.0,
            "candidates": [],
        }

    candidates = []
    for cid, assigned_qids in assignments.items():
        exact_hits = len(exact_set & assigned_qids)
        altered_hits = len(altered_set & assigned_qids)
        total_hits = exact_hits + altered_hits
        if total_hits > 0:
            coverage = total_hits / len(evidence_set)
            wm_boost = 1.5 if cid in watermarks_found else 0.0
            candidates.append(
                {
                    "center_id": cid,
                    "exact_matches": exact_hits,
                    "altered_matches": altered_hits,
                    "total_hits": total_hits,
                    "evidence_coverage": round(coverage, 4),
                    "watermark_match": cid in watermarks_found,
                    "_score": coverage + wm_boost,
                }
            )

    candidates.sort(key=lambda c: (-c["_score"], -c["total_hits"], c["center_id"]))
    top_hits = candidates[0]["total_hits"]
    competing = [c for c in candidates if c["total_hits"] >= max(1, int(0.8 * top_hits))]
    is_mixed = (
        len(watermarks_found) > 1
        or candidates[0]["evidence_coverage"] < 0.75
        or len(competing) > 1
    )

    # Explicit uncertainty breakdown (never claims 100% certainty)
    small_sample = 1.0 - min(1.0, len(evidence_set) / 15.0)
    noise = (len(altered_set) + matches["fabricated_count"]) / max(1, total_items)
    ambiguity = min(1.0, max(0, len(competing) - 1) * 0.35)
    uncertainty = min(0.99, round(0.35 * small_sample + 0.30 * noise + 0.35 * ambiguity, 4))
    if watermarks_found and len(watermarks_found) == 1 and candidates[0]["watermark_match"]:
        uncertainty = max(0.02, round(uncertainty * 0.35, 4))

    for c in candidates:
        c.pop("_score", None)

    return {
        "verdict": "MIXED-SOURCE / AMBIGUOUS LEAK" if is_mixed else "SINGLE-SOURCE LEAK",
        "watermarks_detected": watermarks_found,
        "counts": {
            "total_leaked_items": total_items,
            "exact_matches": len(exact_set),
            "altered_items": len(altered_set),
            "fabricated_items": matches["fabricated_count"],
        },
        "confidence_score": round(1.0 - uncertainty, 4),
        "uncertainty_score": uncertainty,
        "uncertainty_drivers": {
            "small_sample_factor": round(small_sample, 3),
            "noise_alteration_factor": round(noise, 3),
            "overlap_ambiguity_factor": round(ambiguity, 3),
        },
        "candidates": candidates[:top_k],
    }


if __name__ == "__main__":
    print("--- PHASE 4: FORENSIC LEAK ATTRIBUTION ---\n")
    q_bank, assignments = load_exam_data(CENTRAL_DB)
    if not assignments:
        print("Run Phase 1 and Phase 2 first to populate central_exam.db.")
    else:
        c1_qids = list(assignments["CENTER_001"])
        c2_qids = list(assignments["CENTER_002"])

        # Simulate a mixed + altered + fabricated leak
        sample_leak = [
            q_bank[c1_qids[0]],
            q_bank[c1_qids[1]],
            q_bank[c2_qids[0]],
            q_bank[c1_qids[2]].replace("Solve core engineering", "Explain basic engineering"),  # Altered
            "Who won the 2011 Cricket World Cup?",  # Fabricated
        ]
        report = attribute_leak(sample_leak)
        print(json.dumps(report, indent=2))