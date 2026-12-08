// LibraEdge Frontend Controller (Vanilla JS + Chart.js)

let popularChartInstance = null;
let branchChartInstance = null;

function esc(str) {
  if (str === null || str === undefined) return "";
  return String(str)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

async function apiJson(url, options = {}) {
  const res = await fetch(url, {
    headers: { "Content-Type": "application/json", ...(options.headers || {}) },
    ...options,
  });
  const data = await res.json();
  return { ok: res.ok, status: res.status, data };
}

// Navigation
function switchSection(sectionName) {
  document.querySelectorAll(".page-section").forEach((el) => el.classList.remove("active"));
  document.querySelectorAll(".nav-item").forEach((el) => el.classList.remove("active"));

  const target = document.getElementById(`section-${sectionName}`);
  if (target) target.classList.add("active");
  const navBtn = document.querySelector(`.nav-item[data-section="${sectionName}"]`);
  if (navBtn) navBtn.classList.add("active");

  document.getElementById("sidebar").classList.remove("open");

  if (sectionName === "dashboard") refreshDashboard();
  if (sectionName === "records") loadRecords();
  if (sectionName === "stats") loadStatsSection();
  if (sectionName === "anomaly") loadAnomalyStatus();
  if (sectionName === "privacy") loadPrivacyAudit();
}

document.addEventListener("DOMContentLoaded", () => {
  document.querySelectorAll(".nav-item").forEach((btn) => {
    btn.addEventListener("click", () => switchSection(btn.dataset.section));
  });

  document.getElementById("mobileMenuBtn").addEventListener("click", () => {
    document.getElementById("sidebar").classList.toggle("open");
  });

  refreshAuthBadge();
  refreshDashboard();
});

// Auth Badge
async function refreshAuthBadge() {
  const { data } = await apiJson("/api/auth/status");
  const badge = document.getElementById("navAuthBadge");
  const text = document.getElementById("navAuthText");
  if (data.authenticated && data.user) {
    badge.classList.remove("logged-out");
    badge.classList.add("logged-in");
    text.textContent = `${data.user.display_name} (${data.user.role})`;
  } else {
    badge.classList.remove("logged-in");
    badge.classList.add("logged-out");
    text.textContent = "Guest (Not Logged In)";
  }
}

// 1. Dashboard
async function refreshDashboard() {
  const [recRes, popRes, heRes, anomRes] = await Promise.all([
    apiJson("/api/records?limit=5"),
    apiJson("/api/fe/popular"),
    apiJson("/api/he/branch_stats"),
    apiJson("/api/anomaly/status"),
  ]);

  document.getElementById("kpiRecords").textContent = recRes.data.total_records ?? 0;
  document.getElementById("kpiBranches").textContent = (heRes.data.branches || []).length || 3;
  document.getElementById("kpiKiosks").textContent = anomRes.data.active_count ?? 4;
  document.getElementById("kpiQuarantined").textContent = anomRes.data.quarantined_count ?? 0;

  renderCharts(popRes.data.popular_titles || [], heRes.data.branches || []);
}

function renderCharts(popularTitles, branches) {
  if (typeof Chart === "undefined") return;

  const top = popularTitles.slice(0, 7);
  const popCtx = document.getElementById("popularChart").getContext("2d");
  if (popularChartInstance) popularChartInstance.destroy();
  popularChartInstance = new Chart(popCtx, {
    type: "bar",
    data: {
      labels: top.map((t) => t.title),
      datasets: [
        {
          label: "Loans (FE Count)",
          data: top.map((t) => t.count),
          backgroundColor: ["#0d9488", "#2563eb", "#7c3aed", "#ea580c", "#16a34a", "#0891b2", "#db2777"],
          borderRadius: 8,
        },
      ],
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      plugins: { legend: { display: false } },
      scales: { y: { beginAtZero: true, ticks: { precision: 0 } } },
    },
  });

  const branchCtx = document.getElementById("branchChart").getContext("2d");
  if (branchChartInstance) branchChartInstance.destroy();
  branchChartInstance = new Chart(branchCtx, {
    type: "doughnut",
    data: {
      labels: branches.map((b) => b.branch),
      datasets: [
        {
          data: branches.map((b) => b.total_loans),
          backgroundColor: ["#6d28d9", "#db2777", "#f97316"],
          borderWidth: 2,
        },
      ],
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      plugins: { legend: { position: "bottom" } },
    },
  });
}

async function runIbePreview() {
  const box = document.getElementById("ibePreviewOut");
  box.classList.remove("hidden");
  box.textContent = "Extracting temporary identity key from PKG...";
  const { data } = await apiJson("/api/ibe/demo", { method: "POST", body: JSON.stringify({}) });
  box.textContent = JSON.stringify(data, null, 2);
}

// 2. Kiosk Simulator
async function submitKioskEvent(event) {
  event.preventDefault();
  const payload = {
    title: document.getElementById("kTitle").value,
    subject: document.getElementById("kSubject").value,
    branch: document.getElementById("kBranch").value,
    kiosk_id: document.getElementById("kKioskId").value,
    loan_days: Number(document.getElementById("kLoanDays").value),
    reader_card_secret: document.getElementById("kReaderCard").value,
    card_number: document.getElementById("kReaderCard").value, // Included to demonstrate Step 12 stripping
    gps_lat: 12.9716, // Included to demonstrate Step 12 GPS stripping
    simulate_tamper: document.getElementById("kTamper").checked,
    simulated_hour: document.getElementById("kOddHour").checked ? 2 : null,
  };

  const out = document.getElementById("kioskPipelineOutput");
  out.innerHTML = `<p class="muted">Encrypting &amp; sending to edge...</p>`;
  const { ok, data } = await apiJson("/api/kiosk/submit", {
    method: "POST",
    body: JSON.stringify(payload),
  });

  if (!ok || !data.accepted) {
    out.innerHTML = `
      <div class="status-box status-deny">
        <strong>❌ Edge Rejected Submission</strong><br/>
        ${esc(data.error || "Unknown error")}
      </div>
    `;
    refreshDashboard();
    return;
  }

  const p = data.crypto_preview;
  out.innerHTML = `
    <div class="status-box status-allow">
      <strong>✅ Accepted &amp; Stored as Record #${esc(data.record_id)}</strong><br/>
      Dropped Sensitive PII Fields: <code>${esc((data.dropped_sensitive_fields || []).join(", ") || "None")}</code>
    </div>
    <pre class="code-box">${esc(JSON.stringify({
      step12_pseudonym: p.pseudonym,
      step4_ibe_identity: p.ibe_identity,
      step2_aes_gcm_nonce: p.nonce_b64,
      step2_ciphertext_preview: p.ciphertext_b64.slice(0, 64) + "...",
      step3_hmac_sha256: p.hmac_hex,
      step5_abe_policy: p.abe_policy,
      step9_sse_tokens_sample: p.sse_tokens_sample,
      step10_he_days_cipher: p.he_days_cipher_preview,
    }, null, 2))}</pre>
  `;
  refreshDashboard();
}

// 3. Encrypted Records
async function loadRecords() {
  const { data } = await apiJson("/api/records?limit=50");
  const tbody = document.getElementById("recordsTableBody");
  tbody.innerHTML = (data.records || [])
    .map(
      (r) => `
      <tr>
        <td><strong>#${esc(r.id)}</strong></td>
        <td><span class="badge badge-indigo">${esc(r.branch)}</span></td>
        <td class="mono">${esc(r.kiosk_id)}</td>
        <td class="mono">${esc(r.pseudonym)}</td>
        <td class="mono">${esc(r.ibe_identity)}</td>
        <td class="mono">${esc(r.ciphertext_preview)}</td>
        <td class="mono">${esc(r.hmac_preview)}</td>
        <td class="mono">${esc((r.timestamp || "").slice(0, 19))}</td>
      </tr>
    `
    )
    .join("");
}

// 4. SSE Search
async function runSseSearch() {
  const keyword = document.getElementById("sseKeyword").value;
  const box = document.getElementById("sseResultBox");
  box.innerHTML = `<p class="muted">Generating HMAC trapdoor and matching encrypted index...</p>`;

  const { data } = await apiJson("/api/search", {
    method: "POST",
    body: JSON.stringify({ keyword }),
  });

  if (data.error) {
    box.innerHTML = `<div class="status-box status-deny">${esc(data.error)}</div>`;
    return;
  }

  const rowsHtml = (data.matches || [])
    .slice(0, 15)
    .map(
      (m) => `
      <tr>
        <td>#${esc(m.id)}</td>
        <td>${esc(m.branch)}</td>
        <td class="mono">${esc(m.pseudonym)}</td>
        <td class="mono">${esc(m.ciphertext_preview)}</td>
      </tr>
    `
    )
    .join("");

  box.innerHTML = `
    <div class="status-box status-info">
      <strong>Trapdoor Token Sent to Edge:</strong> <code class="mono">${esc(data.trapdoor)}</code><br/>
      <strong>Matches Found:</strong> ${esc(data.match_count)} encrypted record(s). <em>${esc(data.edge_knowledge)}</em>
    </div>
    ${
      data.match_count > 0
        ? `<div class="table-responsive" style="margin-top:12px;"><table class="data-table">
             <thead><tr><th>ID</th><th>Branch</th><th>Pseudonym</th><th>Ciphertext</th></tr></thead>
             <tbody>${rowsHtml}</tbody>
           </table></div>`
        : ""
    }
  `;
}

// 5. ABE Access Control
async function testAbeDecrypt() {
  const payload = {
    record_id: Number(document.getElementById("abeRecordId").value),
    role: document.getElementById("abeRole").value,
    branch: document.getElementById("abeBranch").value,
  };
  const box = document.getElementById("abeResultBox");
  const { data } = await apiJson("/api/abe/decrypt", {
    method: "POST",
    body: JSON.stringify(payload),
  });

  if (data.allowed) {
    box.innerHTML = `
      <div class="status-box status-allow">
        <strong>✅ ALLOWED — Policy Satisfied</strong><br/>
        Policy: <code>${esc(data.policy)}</code> | Your Attributes: <code>${esc(JSON.stringify(data.user_attributes))}</code><br/>
        Reason: ${esc(data.reason)}
      </div>
      <pre class="code-box">${esc(JSON.stringify(data.plaintext, null, 2))}</pre>
    `;
  } else {
    box.innerHTML = `
      <div class="status-box status-deny">
        <strong>⛔ DENIED — Policy Mismatch</strong><br/>
        Record #${esc(data.record_id)} Policy: <code>${esc(data.policy)}</code> | Your Attributes: <code>${esc(JSON.stringify(data.user_attributes))}</code><br/>
        Reason: ${esc(data.reason)}
      </div>
    `;
  }
}

// 6. PRE Inter-Library Share
async function issuePreRekey() {
  const box = document.getElementById("preResultBox");
  const { data } = await apiJson("/api/pre/rekey", { method: "POST", body: JSON.stringify({}) });
  box.innerHTML = `
    <div class="status-box status-info">
      <strong>🔑 Re-Encryption Key Issued: rk(Library A → Inter-Library B)</strong><br/>
      Scheme: <code>${esc(data.scheme)}</code><br/>
      <code>rk = ${esc(data.rk_preview)}</code>
    </div>
  `;
}

async function runPreShare() {
  const record_id = Number(document.getElementById("preRecordId").value);
  const box = document.getElementById("preResultBox");
  const { data } = await apiJson("/api/pre/share", {
    method: "POST",
    body: JSON.stringify({ record_id }),
  });

  box.innerHTML = `
    <div class="status-box status-allow">
      <strong>✅ Record #${esc(data.record_id)} Re-Encrypted &amp; Shared!</strong><br/>
      Edge Saw Plaintext? <strong>${data.edge_saw_plaintext ? "YES" : "NO (Blind Transform)"}</strong><br/>
      Original c1: <code class="mono">${esc(data.original_c1_preview)}</code> → Re-encrypted c1': <code class="mono">${esc(data.reencrypted_c1_preview)}</code>
    </div>
    <pre class="code-box">${esc(JSON.stringify(data.decrypted_by_interlibrary_b, null, 2))}</pre>
  `;
}

// 7. FE + HE Statistics
async function loadStatsSection() {
  const [popRes, avgRes, heRes] = await Promise.all([
    apiJson("/api/fe/popular"),
    apiJson("/api/fe/avg_loan"),
    apiJson("/api/he/branch_stats"),
  ]);

  const topHtml = (popRes.data.popular_titles || [])
    .slice(0, 6)
    .map((t) => `<li><strong>${esc(t.title)}</strong>: ${esc(t.count)} loans</li>`)
    .join("");

  document.getElementById("feStatsBox").innerHTML = `
    <div class="status-box status-allow">
      <strong>Average Loan Duration (fk_avg_loan):</strong> ${esc(avgRes.data.average_loan_days)} days across ${esc(avgRes.data.record_count)} records.<br/>
      <small>${esc(avgRes.data.privacy_guarantee)}</small>
    </div>
    <p style="margin:12px 0 6px;"><strong>Popular Titles (fk_popular):</strong></p>
    <ul>${topHtml}</ul>
  `;

  const branchRows = (heRes.data.branches || [])
    .map(
      (b) => `
      <tr>
        <td><strong>${esc(b.branch)}</strong></td>
        <td>${esc(b.total_loans)}</td>
        <td>${esc(b.total_loan_days)}</td>
        <td>${esc(b.avg_loan_days)}</td>
        <td class="mono">${esc(b.homomorphic_sum_ciphertext_preview)}</td>
      </tr>
    `
    )
    .join("");

  document.getElementById("heStatsBox").innerHTML = `
    <div class="status-box status-info">
      <strong>${esc(heRes.data.scheme)}</strong><br/>
      Grand Total: <strong>${esc(heRes.data.grand_total_loans)} loans</strong> / <strong>${esc(heRes.data.grand_total_days)} loan days</strong>
    </div>
    <div class="table-responsive" style="margin-top:10px;">
      <table class="data-table">
        <thead><tr><th>Branch</th><th>Loans</th><th>Total Days</th><th>Avg Days</th><th>Sum Ciphertext</th></tr></thead>
        <tbody>${branchRows}</tbody>
      </table>
    </div>
  `;
}

// 8. Honey PIN Vault
async function tryHoneyPin() {
  const pin = document.getElementById("honeyPinInput").value;
  const box = document.getElementById("honeyResultBox");
  const { data } = await apiJson("/api/honey/try_pin", {
    method: "POST",
    body: JSON.stringify({ pin }),
  });

  const cls = data.is_real_pin_match ? "status-allow" : "status-info";
  box.innerHTML = `
    <div class="status-box ${cls}">
      <strong>Attempted PIN:</strong> <code>${esc(data.guessed_pin)}</code> →
      <strong>Decrypted PIN:</strong> <code>${esc(data.decrypted_pin)}</code><br/>
      <strong>Decoded Message:</strong> ${esc(data.decrypted_message)}<br/>
      <small>${esc(data.note)}</small>
    </div>
  `;
}

async function demoThreeWrongPins() {
  const box = document.getElementById("honeyResultBox");
  const { data } = await apiJson("/api/honey/try_pin", {
    method: "POST",
    body: JSON.stringify({ demo_three_wrong: true }),
  });
  const cards = (data.three_wrong_attempts || [])
    .map(
      (a) => `
      <div class="status-box status-info">
        <strong>Wrong Guess:</strong> <code>${esc(a.guessed_pin)}</code> →
        <strong>Plausible Decoy PIN:</strong> <code>${esc(a.decrypted_pin)}</code><br/>
        <strong>Plausible Profile:</strong> ${esc(a.decrypted_message)}
      </div>
    `
    )
    .join("");
  box.innerHTML = `<p class="muted">Vault Ciphertext: <code class="mono">${esc(data.vault_ciphertext_hex)}</code> (Real PIN: <code>${esc(data.real_pin_demo_hint)}</code>)</p>${cards}`;
}

// 9. Auth & Handover
function fillLogin(u, p) {
  document.getElementById("authUser").value = u;
  document.getElementById("authPass").value = p;
}

async function loginSession() {
  const username = document.getElementById("authUser").value;
  const password = document.getElementById("authPass").value;
  const { ok, data } = await apiJson("/api/auth/login", {
    method: "POST",
    body: JSON.stringify({ username, password }),
  });
  const box = document.getElementById("authSessionBox");
  box.innerHTML = ok
    ? `<div class="status-box status-allow">Logged in as <strong>${esc(data.user.display_name)}</strong> (${esc(data.user.role)} @ ${esc(data.user.branch)})</div>`
    : `<div class="status-box status-deny">${esc(data.error)}</div>`;
  refreshAuthBadge();
}

async function logoutSession() {
  await apiJson("/api/auth/logout", { method: "POST", body: JSON.stringify({}) });
  document.getElementById("authSessionBox").innerHTML = `<div class="status-box status-info">Session logged out.</div>`;
  refreshAuthBadge();
}

async function generateCityJwt() {
  const { data } = await apiJson("/api/auth/jwt", { method: "POST", body: JSON.stringify({}) });
  document.getElementById("jwtBox").innerHTML = `
    <pre class="code-box">TOKEN:\n${esc(data.token)}\n\nDECODED CLAIMS:\n${esc(JSON.stringify(data.decoded_claims, null, 2))}</pre>
  `;
}

async function generateHandoverTicket() {
  const { data } = await apiJson("/api/auth/ticket", { method: "POST", body: JSON.stringify({}) });
  document.getElementById("redeemTicketInput").value = data.ticket;
  document.getElementById("ticketQrBox").innerHTML = `
    ${data.qr_svg}
    <div class="mono"><strong>${esc(data.ticket)}</strong> (TTL: ${esc(data.ttl_seconds)}s)</div>
  `;
}

async function redeemHandoverTicket() {
  const ticket = document.getElementById("redeemTicketInput").value;
  const { ok, data } = await apiJson("/api/auth/redeem", {
    method: "POST",
    body: JSON.stringify({ ticket }),
  });
  const box = document.getElementById("redeemResultBox");
  if (ok && data.ok) {
    box.innerHTML = `<div class="status-box status-allow">✅ ${esc(data.message)}</div><pre class="code-box">${esc(JSON.stringify(data.mobile_jwt.decoded_claims, null, 2))}</pre>`;
  } else {
    box.innerHTML = `<div class="status-box status-deny">⛔ ${esc(data.error || "Redemption failed")}</div>`;
  }
}

// 10. Anomaly Monitor
async function loadAnomalyStatus() {
  const { data } = await apiJson("/api/anomaly/status");
  const grid = document.getElementById("kioskTilesGrid");
  grid.innerHTML = (data.kiosks || [])
    .map(
      (k) => `
      <div class="kiosk-tile ${k.quarantined ? "quarantined" : ""}">
        <div class="card-header" style="margin-bottom:8px;">
          <strong>${esc(k.kiosk_id)}</strong>
          <span class="badge ${k.quarantined ? "badge-red" : "badge-green"}">${esc(k.status)}</span>
        </div>
        <div class="muted">Branch: <strong>${esc(k.branch)}</strong> | Events: ${esc(k.total_events)}</div>
        <div class="muted">Z-score: ${esc(k.z_score)} | HMAC Fails: ${esc(k.hmac_failures)} | PIN Fails: ${esc(k.pin_failures)}</div>
        ${k.quarantined ? `<div style="margin-top:8px;color:#b91c1c;font-size:12px;"><strong>Reason:</strong> ${esc(k.quarantine_reason)}</div>` : ""}
      </div>
    `
    )
    .join("");

  const alertsEl = document.getElementById("anomalyAlertsList");
  alertsEl.innerHTML = (data.alerts || []).length
    ? data.alerts
        .map(
          (a) => `
          <div class="alert-row">
            <span class="badge ${a.severity === "RELEASED" ? "badge-green" : "badge-red"}">${esc(a.severity)}</span>
            <strong>${esc(a.kiosk_id)}</strong> (${esc(a.branch)}): ${esc(a.message)}
            <span class="muted mono"> [${esc((a.timestamp || "").slice(11, 19))}]</span>
          </div>
        `
        )
        .join("")
    : `<p class="muted">No security alerts recorded yet.</p>`;
}

async function simulateAttack(attackType) {
  const { data } = await apiJson("/api/attack/simulate", {
    method: "POST",
    body: JSON.stringify({ attack_type: attackType, kiosk_id: "kiosk-south-01" }),
  });
  document.getElementById("attackTraceBox").innerHTML = `
    <div class="status-box status-deny">
      <strong>Attack Simulated:</strong> ${esc(data.attack_type)} on <code>${esc(data.target_kiosk)}</code> →
      <strong>Quarantined:</strong> ${data.quarantined ? "YES ⛔" : "NO"}
      <ul style="margin:8px 0 0;">${(data.trace || []).map((t) => `<li>${esc(t)}</li>`).join("")}</ul>
    </div>
  `;
  loadAnomalyStatus();
  refreshDashboard();
}

async function resetAnomalies() {
  await apiJson("/api/anomaly/reset", { method: "POST", body: JSON.stringify({}) });
  document.getElementById("attackTraceBox").innerHTML = `<div class="status-box status-allow">All kiosks restored to ACTIVE.</div>`;
  loadAnomalyStatus();
  refreshDashboard();
}

// 11. Privacy Audit
async function loadPrivacyAudit() {
  const { data } = await apiJson("/api/privacy/audit");
  const checksHtml = (data.checks || [])
    .map(
      (c) => `
      <div class="status-box ${c.passed ? "status-allow" : "status-deny"}">
        <strong>${c.passed ? "✅ PASS" : "⚠️ FAIL"} — ${esc(c.rule)}</strong><br/>
        ${esc(c.detail)}
      </div>
    `
    )
    .join("");

  document.getElementById("privacyAuditBox").innerHTML = `
    <div class="two-col-grid">
      <div class="card accent-fe">
        <div class="card-header">
          <h3>✅ What IS Stored at the Edge</h3>
          <span class="badge badge-green">${esc(data.audited_records)} Records Audited</span>
        </div>
        <ul>${(data.stored_columns || []).map((s) => `<li class="mono">${esc(s)}</li>`).join("")}</ul>
      </div>
      <div class="card accent-anomaly">
        <div class="card-header">
          <h3>🚫 What Is NEVER Stored</h3>
          <span class="badge badge-red">Zero PII</span>
        </div>
        <ul>${(data.never_stored || []).map((s) => `<li>${esc(s)}</li>`).join("")}</ul>
      </div>
    </div>
    <div class="card accent-auth">
      <div class="card-header">
        <h3>🕵️ Automated Privacy Compliance Checks</h3>
        <span class="badge badge-green">${esc(data.privacy_status)}</span>
      </div>
      ${checksHtml}
    </div>
  `;
}

// 12. Full Demo Runner (Step 14)
async function runFullDemo() {
  const consoleEl = document.getElementById("demoConsole");
  const bar = document.getElementById("demoProgressBar");
  consoleEl.innerHTML = `<div class="log-line info">[INIT] Starting 6-stage LibraEdge cryptographic pipeline...</div>`;
  bar.style.width = "10%";

  const { data } = await apiJson("/api/demo/run", { method: "POST", body: JSON.stringify({}) });
  const steps = data.steps || [];

  for (let i = 0; i < steps.length; i++) {
    await new Promise((r) => setTimeout(r, 320));
    const st = steps[i];
    const cls = st.status === "ALERT" ? "alert" : "ok";
    const line = document.createElement("div");
    line.className = `log-line ${cls}`;
    line.textContent = `[${st.stage}] (${st.module}) -> ${st.detail}`;
    consoleEl.appendChild(line);
    bar.style.width = `${Math.round(((i + 1) / steps.length) * 100)}%`;
  }

  const done = document.createElement("div");
  done.className = "log-line info";
  done.textContent = `[DONE] End-to-end demo completed cleanly. Dashboard & Anomaly Monitor updated.`;
  consoleEl.appendChild(done);
  refreshDashboard();
}
