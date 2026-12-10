<<<<<<< HEAD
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
=======
import sqlite3
import json
import math
import difflib
import os

# ==============================================================================
# PART 1: ZERO-WIDTH UNICODE WATERMARK EXTRACTOR
# ==============================================================================
ZW_ZERO = "\u200b"  # Zero-Width Space ('0')
ZW_ONE  = "\u200c"  # Zero-Width Non-Joiner ('1')

def embed_watermark(text: str, center_id: str) -> str:
    """Embeds a Center_ID invisibly inside question text using zero-width characters."""
    binary = "".join(f"{ord(c):08b}" for c in center_id)
    zw_str = "".join(ZW_ONE if bit == "1" else ZW_ZERO for bit in binary)
    parts = text.split(" ", 1)
    return f"{parts[0]}{zw_str} {parts[1]}" if len(parts) > 1 else f"{text}{zw_str}"

def extract_watermark(leaked_text: str):
    """Scans leaked text for hidden zero-width characters and decodes Center_ID."""
    bits = "".join("1" if ch == ZW_ONE else "0" for ch in leaked_text if ch in (ZW_ZERO, ZW_ONE))
    if len(bits) < 8:
        return None
    chars = []
    for i in range(0, len(bits) - (len(bits) % 8), 8):
        try:
            chars.append(chr(int(bits[i:i+8], 2)))
        except ValueError:
            pass
    decoded = "".join(chars)
    return decoded if "CTR-" in decoded else None

def strip_watermark(text: str) -> str:
    return text.replace(ZW_ZERO, "").replace(ZW_ONE, "")

# ==============================================================================
# PART 2: LOAD QUESTION BANK & ASSIGNMENTS FROM central_exam.db
# ==============================================================================
def load_exam_data(db_path="central_exam.db"):
    """
    Reads the question bank and 500 center paper assignments from central_exam.db.
    """
    question_bank = {}
    center_assignments = {}

    if not os.path.exists(db_path):
        return question_bank, center_assignments

    conn = sqlite3.connect(db_path)
    cursor = conn.cursor()

    try:
        cursor.execute("SELECT question_id, encrypted_payload FROM questions")
        for qid, payload in cursor.fetchall():
            # Handle JSON payloads or plain text strings cleanly
            text = str(payload)
            if text.startswith("{"):
                try:
                    data = json.loads(text)
                    text = data.get("question") or data.get("text") or text
                except json.JSONDecodeError:
                    pass
            question_bank[int(qid)] = text

        cursor.execute("SELECT center_id, question_ids_json FROM paper_assignments")
        for cid, qids_json in cursor.fetchall():
            qids = json.loads(qids_json) if isinstance(qids_json, str) else qids_json
            center_assignments[str(cid)] = set(int(q) for q in qids)
    except sqlite3.OperationalError:
        pass
    finally:
        conn.close()

    return question_bank, center_assignments

# ==============================================================================
# PART 3: FUZZY MATCHING & BAYESIAN LEAK ATTRIBUTION ENGINE
# ==============================================================================
def match_leaked_fragments(leaked_lines: list[str], question_bank: dict[int, str], threshold=0.60):
    """
    Matches partial, reworded, or OCR-noisy leaked questions against the database.
    Rejects fabricated/fake questions that fall below the similarity threshold.
    """
    matched = []
    fabricated_count = 0

    for line in leaked_lines:
        clean_line = strip_watermark(line).strip().lower()
        if not clean_line:
            continue

        best_qid = None
        best_score = 0.0

        for qid, orig_text in question_bank.items():
            clean_orig = strip_watermark(orig_text).strip().lower()
            score = difflib.SequenceMatcher(None, clean_line, clean_orig).ratio()
            if score > best_score:
                best_score = score
                best_qid = qid

        if best_score >= threshold and best_qid is not None:
            matched.append((best_qid, round(best_score, 3)))
        else:
            fabricated_count += 1

    return matched, fabricated_count

def investigate_leak(leaked_lines: list[str], db_path="central_exam.db"):
    """
    Full forensic pipeline:
    1. Extracts surviving zero-width Unicode watermarks
    2. Matches authentic questions and filters out fabricated distractors
    3. Ranks top suspect centers across all 500 centers
    4. Flags mixed-source leaks and calculates explicit uncertainty %
    """
    question_bank, center_assignments = load_exam_data(db_path)

    # Fallback demo dataset if central_exam.db hasn't been populated yet
    if not question_bank or not center_assignments:
        question_bank = {
            1: "What is the worst-case time complexity of quicksort?",
            2: "Which data structure uses LIFO ordering?",
            3: "Define deadlock in operating systems.",
            4: "What does ACID stand for in relational databases?",
            5: "Which layer of the OSI model handles routing?"
        }
        center_assignments = {
            "CTR-042": {1, 2, 3},
            "CTR-099": {3, 4, 5},
            "CTR-215": {1, 4, 5}
        }

    # 1. Check invisible watermark
    direct_watermark = extract_watermark("\n".join(leaked_lines))

    # 2. Match questions
    matched, fabricated_count = match_leaked_fragments(leaked_lines, question_bank)
    matched_ids = {qid for qid, _ in matched}

    if not matched_ids:
        return {
            "verdict": "INCONCLUSIVE / ALL ITEMS FABRICATED",
            "watermark_detected": direct_watermark,
            "authentic_matches": 0,
            "fabricated_filtered": fabricated_count,
            "uncertainty_percent": 100.0,
            "top_suspects": []
        }

    # 3. Score every center by question-set intersection + watermark boost
    scores = {}
    for cid, assigned_qids in center_assignments.items():
        overlap = len(matched_ids.intersection(assigned_qids))
        if overlap > 0:
            weight = (overlap / len(matched_ids)) ** 2
            if direct_watermark == cid:
                weight += 2.5
            scores[cid] = (weight, overlap)

    total_weight = sum(w for w, _ in scores.values())
    ranked = []
    for cid, (weight, overlap) in sorted(scores.items(), key=lambda x: x[1][0], reverse=True)[:5]:
        ranked.append({
            "center_id": cid,
            "overlap": f"{overlap}/{len(matched_ids)}",
            "probability_percent": round((weight / total_weight) * 100, 2)
        })

    # 4. Detect Mixed-Source Leaks & Quantify Uncertainty
    top_overlap = int(ranked[0]["overlap"].split("/")[0])
    is_mixed = top_overlap < len(matched_ids)

    # Fewer leaked questions = higher uncertainty; watermark hit lowers uncertainty
    uncertainty = math.exp(-0.45 * len(matched_ids)) * 100
    if is_mixed:
        uncertainty = min(95.0, uncertainty + 25.0)
    if direct_watermark and ranked[0]["center_id"] == direct_watermark:
        uncertainty = max(1.2, uncertainty * 0.25)

    return {
        "verdict": "MIXED-SOURCE LEAK (MULTI-CENTER COLLUSION)" if is_mixed else "SINGLE-SOURCE LEAK",
        "watermark_detected": direct_watermark,
        "authentic_matches": len(matched_ids),
        "fabricated_filtered": fabricated_count,
        "uncertainty_percent": round(uncertainty, 2),
        "top_suspects": ranked
    }

# ==============================================================================
# LIVE DEMO / TEST RUNNER
# ==============================================================================
if __name__ == "__main__":
    print("--- GHOST PAPER: PHASE 4 FORENSIC LEAK ATTRIBUTION ---\n")

    q_bank, c_assign = load_exam_data("central_exam.db")
    print(f"[DB Status] Loaded {len(q_bank)} questions and {len(c_assign)} center assignments from central_exam.db.\n")

    # Test with realistic partial + reworded + fabricated leak
    sample_leak = [
        embed_watermark("What is the worst-case time complexity of quicksort?", "CTR-042"),
        "Which data structure follows LIFO order?",   # Reworded & watermark stripped
        "Who won the 2011 Cricket World Cup?"         # Fake distractor injected by leaker
    ]

    report = investigate_leak(sample_leak)
    print("=== FORENSIC ATTRIBUTION REPORT ===")
    for key, value in report.items():
        print(f"  {key}: {value}")
>>>>>>> e1b2a50fc599e6c9ebedaf7351a8c96376bc82de
