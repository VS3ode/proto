const STAGE_ORDER = ['tab-setter', 'tab-checker', 'tab-gen', 'tab-trustee', 'tab-online', 'tab-offline', 'tab-forensics'];
let currentStageIdx = 0;
let verifiedSetterNum = null;
let onlineWrongAttempts = 0;
let lastDecryptedLines = [];
let timerInterval = null;
let secondsLeft = 1799;

function showNotification(msg) {
  const toggle = document.getElementById('alert-notify-toggle');
  if (toggle && !toggle.checked) return;
  const toast = document.getElementById('notification-toast');
  toast.style.display = 'block';
  toast.textContent = '\u26A0 SECURITY ALERT: ' + msg;
}

function hideNotification() {
  const toast = document.getElementById('notification-toast');
  if (toast) toast.style.display = 'none';
}

function openTab(tabId, btn) {
  document.querySelectorAll('.tab-content').forEach(el => el.classList.remove('active'));
  document.querySelectorAll('.tab-btn').forEach(el => el.classList.remove('active'));
  document.getElementById(tabId).classList.add('active');
  if (btn) btn.classList.add('active');
  currentStageIdx = STAGE_ORDER.indexOf(tabId);
  const ind = document.getElementById('stage-indicator');
  if (ind) ind.textContent = `Stage ${currentStageIdx + 1} of ${STAGE_ORDER.length}`;
  if (tabId === 'tab-trustee') {
    loadBlindManifest();
    startTrusteeTimer();
  }
}

function stepStage(delta) {
  const nextIdx = Math.max(0, Math.min(STAGE_ORDER.length - 1, currentStageIdx + delta));
  const nextTabId = STAGE_ORDER[nextIdx];
  openTab(nextTabId, document.getElementById('btn-' + nextTabId));
}

function startTrusteeTimer() {
  if (timerInterval) return;
  timerInterval = setInterval(() => {
    if (secondsLeft > 0) secondsLeft--;
    const m = Math.floor(secondsLeft / 60);
    const s = secondsLeft % 60;
    const el = document.getElementById('trustee-timer');
    if (el) el.textContent = `${String(m).padStart(2, '0')}m ${String(s).padStart(2, '0')}s`;
  }, 1000);
}

async function loadStats() {
  const res = await fetch('/api/stats');
  const d = await res.json();
  document.getElementById('live-stats').innerHTML =
    `<span>Setters: <strong>${d.setters}</strong></span>` +
    `<span>Bank Questions: <strong>${d.questions}</strong></span>` +
    `<span>Final Sealed DB: <strong>${d.final_vetted}</strong></span>` +
    `<span>Max Centers: <strong>500</strong></span>`;
}

async function verifySetterStep1() {
  const email = document.getElementById('setter-email').value.trim().toLowerCase();
  const password = document.getElementById('setter-pass').value.trim();
  const res = await fetch('/api/setter-step1', { method: 'POST', body: JSON.stringify({ email, password }) });
  const d = await res.json();
  const out = document.getElementById('setter-s1-out');
  if (d.error) { out.style.display = 'block'; out.className = 'terminal error'; out.textContent = d.error; }
  else {
    verifiedSetterNum = d.setter_num;
    out.style.display = 'none';
    document.getElementById('setter-step1-box').style.display = 'none';
    document.getElementById('setter-step2-box').style.display = 'block';
    document.getElementById('setter-id').value = `SET-${String(d.setter_num).padStart(2, '0')}`;
  }
}

async function verifySetterStep2() {
  const setter_id = document.getElementById('setter-id').value.trim().toUpperCase();
  const unique_password = document.getElementById('setter-unique-pass').value.trim();
  const res = await fetch('/api/setter-step2', {
    method: 'POST',
    body: JSON.stringify({ setter_num: verifiedSetterNum, setter_id, unique_password })
  });
  const d = await res.json();
  const out = document.getElementById('setter-s2-out');
  if (d.error) {
    out.style.display = 'block';
    out.className = 'terminal error';
    out.textContent = d.error;
  } else {
    out.style.display = 'none';
    document.getElementById('setter-step2-box').style.display = 'none';
    document.getElementById('setter-workspace').style.display = 'block';
    document.getElementById('setter-welcome').textContent = `AUTHENTICATED: ${setter_id} | Quota Used: ${d.count} / 75 Questions`;
  }
}

function logoutSetter() {
  verifiedSetterNum = null;
  document.getElementById('setter-workspace').style.display = 'none';
  document.getElementById('setter-step2-box').style.display = 'none';
  document.getElementById('setter-step1-box').style.display = 'block';
}

async function uploadQuestionFile() {
  const fileInput = document.getElementById('upload-file');
  const out = document.getElementById('upload-out');
  if (!fileInput.files.length) { out.className = 'terminal error'; out.textContent = 'Select a .pdf, .txt, or .docx file first!'; return; }
  const file = fileInput.files[0];
  const difficulty = document.getElementById('upload-diff').value;
  const reader = new FileReader();
  reader.onload = async function(e) {
    const file_b64 = e.target.result.split(',')[1];
    const res = await fetch('/api/setter-upload', {
      method: 'POST',
      body: JSON.stringify({ setter_num: verifiedSetterNum, filename: file.name, difficulty, file_b64 })
    });
    const d = await res.json();
    out.className = d.error ? 'terminal error' : 'terminal';
    out.textContent = d.error ? d.error : JSON.stringify(d, null, 2);
    if (d.quota_used) document.getElementById('setter-welcome').textContent = `AUTHENTICATED: SET-${String(verifiedSetterNum).padStart(2, '0')} | Quota Used: ${d.quota_used} Questions`;
    loadStats();
  };
  reader.readAsDataURL(file);
}

async function runQuestionChecker() {
  const out = document.getElementById('checker-out');
  out.className = 'terminal';
  out.textContent = 'Verifying setter signatures and sealing Final DB...';
  const res = await fetch('/api/question-checker', { method: 'POST', body: '{}' });
  const d = await res.json();
  out.textContent = JSON.stringify(d, null, 2);
  loadStats();
}

// PASTE THESE TWO FUNCTIONS RIGHT HERE:
async function checkSupervisorAlerts() {
  const sup_id = document.getElementById('sup-id').value.trim().toUpperCase();
  const sup_pass = document.getElementById('sup-pass').value.trim();
  const out = document.getElementById('checker-out');
  out.className = 'terminal';
  out.textContent = 'Authenticating Blind Supervisor & fetching encrypted audit alerts...';

  try {
    const res = await fetch('/api/supervisor-monitor', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ sup_id, sup_pass })
    });
    const d = await res.json();
    out.className = d.error ? 'terminal error' : 'terminal';
    out.textContent = JSON.stringify(d, null, 2);
    if (d.error) showNotification(d.error);
  } catch (err) {
    out.className = 'terminal error';
    out.textContent = 'Request failed: ' + err.message;
  }
}

async function resetSetterLockDemo() {
  const sup_id = document.getElementById('sup-id').value.trim().toUpperCase();
  const sup_pass = document.getElementById('sup-pass').value.trim();
  const out = document.getElementById('checker-out');
  out.className = 'terminal';
  out.textContent = 'Verifying Supervisor credentials to reset Setter lock...';

  try {
    const res = await fetch('/api/supervisor-unlock-demo', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ sup_id, sup_pass })
    });
    const d = await res.json();
    out.className = d.error ? 'terminal error' : 'terminal';
    out.textContent = JSON.stringify(d, null, 2);
  } catch (err) {
    out.className = 'terminal error';
    out.textContent = 'Request failed: ' + err.message;
  }
}

async function generateAndInspectCenter() {
  hideNotification();
  const cid = document.getElementById('gen-cid').value.trim().toUpperCase();
  const out = document.getElementById('gen-out');
  out.className = 'terminal';
  out.textContent = 'Generating 25 candidate papers & ranking Top 10 by whole-paper quality...';

  try {
    const res = await fetch('/api/generate-variant', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ center_id: cid })
    });
    const d = await res.json();
    if (d.error) {
      out.className = 'terminal error';
      out.textContent = d.error;
      showNotification(d.error);
    } else {
      out.className = 'terminal';
      out.textContent = JSON.stringify(d, null, 2);
    }
  } catch (err) {
    out.className = 'terminal error';
    out.textContent = 'Request failed: ' + err.message;
  }
}


async function loadBlindManifest() {
  const res = await fetch('/api/blind-manifest');
  const d = await res.json();
  document.getElementById('blind-manifest-box').textContent = JSON.stringify(d, null, 2);
}

async function generateToken() {
  const votes = Array.from(document.querySelectorAll('.t-chk:checked')).map(el => {
    const idx = parseInt(el.value);
    const passcode = document.getElementById('t-pass-' + idx).value.trim();
    return { index: idx, passcode };
  });

  const res = await fetch('/api/release', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ votes })
  });
  const d = await res.json();
  const out = document.getElementById('token-out');
  if (d.error) {
    out.className = 'terminal error'; out.textContent = d.error;
    showNotification(d.error);
    document.getElementById('byte-label').textContent = 'BLOCKED';
    document.getElementById('byte-bar').style.width = '0%';
  } else {
    hideNotification();
    out.className = 'terminal'; out.textContent = JSON.stringify(d, null, 2);
    document.getElementById('byte-label').textContent = `${d.byte_size} / 200 Bytes (${Math.round((d.byte_size/200)*100)}% used)`;
    document.getElementById('byte-bar').style.width = `${(d.byte_size / 200) * 100}%`;
    document.getElementById('online-token').value = d.hex_token;
    document.getElementById('offline-hex-payload').value = d.hex_token;
  }
}


async function loginOnlineCenter() {
  const cid = document.getElementById('online-cid').value.trim().toUpperCase();
  const pwd = document.getElementById('online-pass').value.trim();
  const session_id = document.getElementById('online-session-id').value.trim().toUpperCase();
  const tok = document.getElementById('online-token').value.trim();
  const errBox = document.getElementById('online-login-out');

  const res = await fetch('/api/online-login', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ center_id: cid, password: pwd, session_id, hex_token: tok })
  });
  const d = await res.json();

  if (d.auth_failed) {
    onlineWrongAttempts++;
    if (onlineWrongAttempts >= 3) {
      onlineWrongAttempts = 0; errBox.style.display = 'none';
      document.getElementById('online-pass').value = '';
      showNotification(`3 Failed Password Attempts on Online Center (${cid})! Session terminated and reset to Stage 1.`);
      openTab('tab-setter', document.getElementById('btn-tab-setter'));
      return;
    }
    errBox.style.display = 'block'; errBox.className = 'terminal error';
    errBox.textContent = `WRONG CREDENTIALS (${onlineWrongAttempts}/3 attempts used)!`;
    return;
  }

  if (d.error) {
    errBox.style.display = 'block'; errBox.className = 'terminal error'; errBox.textContent = d.error;
    showNotification(d.error);
    return;
  }

  onlineWrongAttempts = 0;
  hideNotification();
  errBox.style.display = 'none';
  document.getElementById('online-login-box').style.display = 'none';
  document.getElementById('online-workspace').style.display = 'block';
  document.getElementById('online-header-title').textContent = `Online Center Live Stream: ${cid} (${d.session_id})`;
  document.getElementById('online-paper-body').textContent =
    `[AUDIT LOGGED]: KEY_RECEIVED -> UNLOCK_ATTEMPTED -> UNLOCKED_ONLINE\n` +
    `[AAD CONTEXT]: ${d.aad_verified}\n\n` +
    d.sample_lines.join('\n');

  const wm = document.getElementById('wm-layer');
  wm.innerHTML = `<span>CONFIDENTIAL | ${cid} | INVIGILATOR AUDIT</span><span>DO NOT LEAK | ${cid} | LIVE STREAM</span><span>TRACEABLE ID | ${cid} | GHOST PAPER</span>`;
  setWatermarkView('admin');
}


function setWatermarkView(role) {
  const wm = document.getElementById('wm-layer');
  if (role === 'student') wm.classList.add('student-hidden');
  else wm.classList.remove('student-hidden');
}

function triggerMalpractice(reason) {
  showNotification(`${reason.toUpperCase()} DETECTED AT ONLINE CENTER! INCIDENT LOGGED!`);
}

async function unlockOfflineCenter() {
  const cid = document.getElementById('offline-cid').value.trim().toUpperCase();
  const pin = document.getElementById('offline-pin').value.trim();
  const hex_token = document.getElementById('offline-hex-payload').value.trim();
  const res = await fetch('/api/unlock', { method: 'POST', body: JSON.stringify({ center_id: cid, pin, hex_token }) });
  const d = await res.json();
  const out = document.getElementById('offline-unlock-out');
  if (d.error) {
    out.className = 'terminal error';
    out.textContent = d.error;
    showNotification(d.error);
  } else {
    hideNotification();
    out.className = 'terminal';
    lastDecryptedLines = d.sample_lines;
    out.textContent = `DECRYPTED PAPER FOR ${cid}\nAudit: ${d.audit_status}\n\n` + d.sample_lines.join('\n');
  }
}

function copyLeakSample() {
  if (lastDecryptedLines.length > 1) {
    document.getElementById('leak-text').value = lastDecryptedLines.slice(1, 4).join('\n') + '\nWhat is the capital of Mars?';
  }
  openTab('tab-forensics', document.getElementById('btn-tab-forensics'));
}

async function runForensics() {
  const out = document.getElementById('forensic-out');
  const tbody = document.getElementById('suspect-table-body');
  out.textContent = 'Evaluating Match_Score(c) and Uncertainty(c) across all 500 centers...';

  const lines = document.getElementById('leak-text').value.split(/\r?\n/);
  const capture_channel = document.getElementById('capture-channel').value;
  const claimed_college = document.getElementById('claimed-college').value.trim().toUpperCase();
  const viral_timing = document.getElementById('viral-timing').value;

  const res = await fetch('/api/forensics', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ lines, capture_channel, claimed_college, viral_timing })
  });
  const d = await res.json();

  document.getElementById('conf-label').textContent = `Prime Match Score M(c): ${d.prime_match_score}`;
  document.getElementById('unc-label').textContent = `Uncertainty U(c): ${d.prime_uncertainty_percent}%`;
  document.getElementById('unc-bar').style.width = `${d.prime_uncertainty_percent}%`;

  if (!d.suspect_dashboard || d.suspect_dashboard.length === 0) {
    tbody.innerHTML = `<tr><td colspan="5" style="padding:10px; color:#ef4444;">No matching center variants found in database.</td></tr>`;
  } else {
    tbody.innerHTML = d.suspect_dashboard.map((s, i) => `
      <tr style="border-bottom:1px solid #1f2937; background:${i === 0 ? 'rgba(14,165,233,0.12)' : 'transparent'};">
        <td style="padding:8px; font-weight:bold; color:${i === 0 ? '#38bdf8' : '#e2e8f0'};">${s.dashboard_rank_role}</td>
        <td style="padding:8px; font-family:monospace;">${s.center_id}</td>
        <td style="padding:8px; color:#cbd5e1;">${s.matched_details_and_audit_signals}</td>
        <td style="padding:8px; font-weight:bold; color:#10b981;">${s.match_score.toFixed(2)}</td>
        <td style="padding:8px; font-weight:bold; color:${s.uncertainty_band === 'Low' ? '#10b981' : (s.uncertainty_band === 'Moderate' ? '#f59e0b' : '#ef4444')};">${s.uncertainty_percent}% (${s.uncertainty_band})</td>
      </tr>
    `).join('');
  }

  out.textContent = JSON.stringify({
    verdict: d.verdict,
    decoy_claim_audit: d.decoy_claim_audit,
    uncertainty_causes_evaluated: d.uncertainty_causes_evaluated
  }, null, 2);
}


loadStats();
