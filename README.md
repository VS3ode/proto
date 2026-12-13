# protoGHOST PAPER | ASTRA 2026


Secure, Resilient & Traceable Examination Ecosystem for Fair Assessment, Controlled Information Disclosure & Intelligent Leak Attribution

Institution: MVJ College of Engineering, Bengaluru (Autonomous Institution)
Team Name: VS3ODE
Team Members: Sayantani, Shravani, Sanjana, Vaishnavi

Overview

GHOST PAPER is a zero-trust, fail-closed examination security and forensic attribution platform built to eliminate question paper leaks across 500 examination centers (including ~20% offline/air-gapped terminals). Rather than merely encrypting a static PDF, the system enforces cryptographic separation of duties, blind threshold governance, center-bound sealing, and statistical leak attribution with explicit uncertainty modeling.

The 7-Stage Pipeline

1. Stage 1 — Credentialed Question Setter Portal (40 Setters)
	• Two-step setter authentication (Email + Password → Setter ID + Passcode).
	• Enforces a strict 75-question quota per setter, deduplicates submissions, encrypts items, and attaches an HMAC-SHA256 setter_sig.
	• Automatically revokes Setter access once question sets are intaken and sealed into the Final DB.
2. Stage 2 — Question Checker, Final DB Sealing & Blind Supervisor
	• Verifies setter_sig, removes cross-setter duplicates, computes a canonical bank_commit_sha256, and seals approved items into final_vetted.db using AES-256-GCM + AAD.
	• Includes a Zero-Plaintext Blind Supervisor (SUP-01) dashboard to inspect hash-chained audit_logs alerts without exposing question text.
3. Stage 3 — Authorized Paper Generation & Top-10 Whole-Paper Ranking
	• Requires Exam Controller credentials (GEN-ADMIN) and enforces center bounds (CTR-001 to CTR-500).
	• Generates distinct 90-question variants (30 Easy : 30 Medium : 30 Difficult, max ≤ 6 questions per setter) and ranks the Top 10 best quality papers per center.
4. Stage 4 — Authenticated 3-of-5 Blind Trustee Quorum
	• Zero-Exposure Policy: Trustees review only the 10 ranked paper digests and structural statistics—never raw questions.
	• Any 3 of 5 individually authenticated trustees recover the master seed via Shamir's Secret Sharing and generate a 56-byte (≤ 200 B budget) HMAC-signed hex release token with Ed25519 signature receipts.
5. Stage 5 — Online Center Live Stream & Automated Tamper Gates
	• Authenticates online centers (CTR-001 to CTR-400), validates session/center AAD bindings and release timestamps, and decrypts in memory with dynamic invigilator watermarks.
	• Automatically triggers fail-closed RED alerts on CROSS_CENTER_OR_SESSION_MISMATCH, EARLY_DISPLAY_BLOCKED, BUNDLE_TAMPER_DETECTED, or AUDIT_CHAIN_BROKEN.
6. Stage 6 — Air-Gapped Offline Center Terminal (~20% Centers)
	• Pre-staged local SQLite bundles (offline_center.db) unlock offline using the 56-byte (≤ 200 B) release token and local center PIN (PIN-CTR-405), verifying Merkle proofs and logging signed unlock receipts.
7. Stage 7 — Leak Attribution & Uncertainty Modeling
	• Evaluates leaked snippets (digital copy, blurry photo, or OCR/retyped text) across all 500 center variants using:
\(\text{Match\_Score}(c)=0.35\times \text{Q\_Overlap}+0.30\times \text{Watermark\_Detail}+0.25\times \text{Option\_Order}+0.10\times \text{Audit\_Risk}\)
\(\text{Uncertainty}(c)=100\%\times \left[1-\text{Match\_Score}(c)\times \text{Coverage\_Factor}\times \text{Capture\_Fidelity}\right]\)
	• Ranks Prime Suspect (#1) vs. Suspect Set on the Investigator Dashboard while filtering fabricated decoys.

Project Structure

Show Code
Download diagram SVG

Quick Start

1. Clone the repository & enter the directory:bash
git clone <your-repo-url>
cd proto
Use code with caution.
2. Start the Control Center server (Python 3.10+ standard library only):bash
python app.py
Use code with caution.
3. Open in browser:
Navigate to http://127.0.0.1:8000

Demo Credentials Reference


Stage / Role	ID / Email	Password / Passcode
Setter 1 (Stage 1)
	setter01@ghostpaper.in → SET-01	mail123 → set123
Setter 2 (Stage 1)
	setter02@ghostpaper.in → SET-02	mail456 → set456
Setter 3 (Stage 1)
	setter03@ghostpaper.in → SET-03	mail789 → set789
Blind Supervisor (Stage 2)
	SUP-01	sup2026
Paper Generator (Stage 3)
	GEN-ADMIN	gen2026
5 Blind Trustees (Stage 4)
	Any 3 of 5 Trustees	tr1pass, tr2pass, tr3pass, tr4pass, tr5pass
Online Center (Stage 5)
	CTR-042 (Session: SESSION-2026-A)	PASS-CTR-042
Offline Center (Stage 6)
	CTR-405	PIN-CTR-405