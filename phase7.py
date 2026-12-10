import hashlib
import json
import sqlite3
import time
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from phase1_question_bank import CENTRAL_DB, init_databases
from phase2_generator_autochecker import autocheck_variant, embed_watermark, run_phase2
from phase3_trustee_unlock import TrusteeReleaseGate
from phase5_center_delivery import offline_center_unlock, stage_center_credentials
from phase6_leak_attribution import analyze_leak, load_forensic_index


def banner(title: str):
    print("\n" + "=" * 72)
    print(f"  {title}")
    print("=" * 72)


def run_all_demos():
    master_seed = hashlib.sha256(b"ghost-paper-master-seed-v1").digest()[:16]
    authority_priv = Ed25519PrivateKey.generate()
    authority_pub = authority_priv.public_key()

    # Ensure Phase 1 DBs are ready
    init_databases()

    # ==========================================================================
    # DEMO 1: Paper Generation + AutoChecker (Green Flag vs. Red Flag)
    # ==========================================================================
    banner("DEMO 1: QP GENERATION & AUTOCHECKER (GREEN vs. RED FLAG)")
    run_phase2(num_centers=500, master_seed=master_seed)
    stage_center_credentials(authority_pub)

    # Test Case A: Broken set with 7 questions from Setter 1
    setter_violation = []
    q_id = 1
    for t in range(1, 11):
        for diff in ("easy", "med", "diff"):
            for _ in range(3):
                # Force first 7 questions to Setter 1, rest spread safely
                sid = 1 if q_id <= 7 else ((q_id % 39) + 2)
                setter_violation.append(
                    {"question_id": q_id, "setter_id": sid, "topic_id": t, "difficulty_label": diff}
                )
                q_id += 1
    flag_a, reasons_a = autocheck_variant(setter_violation, existing_sets=[])
    print(f"[Red-Flag Test A - 7 Qs from Setter 1] -> {flag_a} | {reasons_a}")

    # Test Case B: Broken set with duplicate question_id
    dup_violation = list(setter_violation)
    dup_violation[0] = dict(dup_violation[1], setter_id=2)
    for i in range(7):
        dup_violation[i]["setter_id"] = i + 2  # fix setter cap so only duplicate triggers
    flag_b, reasons_b = autocheck_variant(dup_violation, existing_sets=[])
    print(f"[Red-Flag Test B - Duplicate Q_ID]     -> {flag_b} | {reasons_b}")

    # ==========================================================================
    # DEMO 2: 3-of-5 Trustee Gate (Out-of-Order, Retries, Early-Unlock Block)
    # ==========================================================================
    banner("DEMO 2: 3-OF-5 TRUSTEE RELEASE GATE & <= 200-BYTE PAYLOAD")
    central_conn = sqlite3.connect(CENTRAL_DB)
    gate = TrusteeReleaseGate(master_seed, authority_priv)
    release_tag = b"EXAM-2026-DEMO-RELEASE"
    now = int(time.time())
    not_before = now
    not_after = now + 1800

    # Out-of-order + retried approvals: Trustee 4, Trustee 1, duplicate Trustee 4
    for tid in (4, 1, 4):
        sig = gate.trustees[tid]["priv"].sign(release_tag)
        print(" ", gate.submit_approval(tid, sig, release_tag, central_conn))

    # Attempt release with only 2 unique trustees (should fail)
    try:
        gate.issue_offline_payload("CENTER_401", 401, not_before, not_after, central_conn, now=now)
    except PermissionError as e:
        print(f"[Blocked <3 Quorum]  -> {e}")

    # 3rd unique trustee approves (Trustee 5)
    sig5 = gate.trustees[5]["priv"].sign(release_tag)
    print(" ", gate.submit_approval(5, sig5, release_tag, central_conn))

    # Attempt early unlock before not_before (should fail)
    try:
        gate.issue_offline_payload(
            "CENTER_401", 401, not_before, not_after, central_conn, now=not_before - 120
        )
    except PermissionError as e:
        print(f"[Blocked Early Time] -> {e}")

    # Valid release inside window
    offline_payload = gate.issue_offline_payload(
        "CENTER_401", 401, not_before, not_after, central_conn, now=now + 10
    )
    assert len(offline_payload) <= 200
    print(
        f"[Issued Offline Token] -> Size: {len(offline_payload)} bytes (<= 200 B) | "
        f"Hex: {offline_payload.hex()[:44]}..."
    )
    central_conn.close()

    # ==========================================================================
    # DEMO 3: Offline Center Unlock + Cross-Center Failure
    # ==========================================================================
    banner("DEMO 3: OFFLINE CENTER UNLOCK & CROSS-CENTER FAIL-CLOSED CHECK")
    unlocked_paper = offline_center_unlock(
        "CENTER_401", offline_payload, authority_pub, now=now + 15
    )
    print(
        f"[CENTER_401 Offline Unlock] -> SUCCESS! Decrypted {len(unlocked_paper['questions'])} "
        f"questions (Variant #{unlocked_paper['variant_id']})."
    )

    # Test same token on a different center (CENTER_402) -> must fail closed
    try:
        offline_center_unlock("CENTER_402", offline_payload, authority_pub, now=now + 15)
        print("[ERROR] CENTER_402 should not have decrypted CENTER_401's token!")
    except PermissionError as e:
        print(f"[CENTER_402 Cross-Center Test] -> BLOCKED as expected: {e}")

    # ==========================================================================
    # DEMO 4: Partial / Mixed Leak Attribution & Uncertainty Report
    # ==========================================================================
    banner("DEMO 4: PARTIAL / MIXED LEAK ATTRIBUTION & UNCERTAINTY REPORT")
    q_bank, variants = load_forensic_index(CENTRAL_DB)
    c1_qids = list(variants[0]["question_set"])  # CENTER_001
    c2_qids = list(variants[1]["question_set"])  # CENTER_002

    mixed_leak_snippet = [
        embed_watermark(q_bank[c1_qids[0]]["text"], "CENTER_001"),
        q_bank[c1_qids[1]]["text"],
        q_bank[c2_qids[0]]["text"],
        q_bank[c1_qids[2]]["text"].replace("Solve core engineering", "Explain basic engineering"),
        "Who won the 2011 Cricket World Cup?",  # Fabricated distractor
    ]

    report = analyze_leak(mixed_leak_snippet, CENTRAL_DB)
    print(json.dumps(report, indent=2))
    banner("ALL 4 STAGE-7 DEMOS COMPLETED SUCCESSFULLY")


if __name__ == "__main__":
    run_all_demos()