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
    print(