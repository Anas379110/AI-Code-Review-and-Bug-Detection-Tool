const $ = (id) => document.getElementById(id);

let currentFindings = [];
let activeSeverity = "all";

function showTab(which) {
  $("tab-code").classList.toggle("active", which === "code");
  $("tab-pr").classList.toggle("active", which === "pr");
  $("form-code").classList.toggle("hidden", which !== "code");
  $("form-pr").classList.toggle("hidden", which !== "pr");
}

$("tab-code").addEventListener("click", () => showTab("code"));
$("tab-pr").addEventListener("click", () => showTab("pr"));

function setStatus(text, isError) {
  const el = $("status");
  el.textContent = text;
  el.classList.toggle("error", !!isError);
}

async function postJSON(url, body) {
  const resp = await fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  const data = await resp.json().catch(() => ({}));
  if (!resp.ok) {
    throw new Error(data.detail || `Request failed (HTTP ${resp.status})`);
  }
  return data;
}

$("form-code").addEventListener("submit", async (e) => {
  e.preventDefault();
  const code = $("code").value;
  const filename = $("filename").value.trim();
  if (!code.trim()) { setStatus("Paste some code first.", true); return; }
  setStatus("Analyzing…");
  try {
    const report = await postJSON("/api/reviews", { code, filename: filename || null });
    renderReport(report);
    setStatus("");
    loadHistory();
  } catch (err) {
    setStatus(err.message, true);
  }
});

$("form-pr").addEventListener("submit", async (e) => {
  e.preventDefault();
  const pr_url = $("pr-url").value.trim();
  setStatus("Fetching the pull request from GitHub and analyzing…");
  try {
    const report = await postJSON("/api/reviews/github", { pr_url });
    renderReport(report);
    setStatus("");
    loadHistory();
  } catch (err) {
    setStatus(err.message, true);
  }
});

function renderReport(report) {
  $("result").classList.remove("hidden");
  $("score-value").textContent = report.score;
  $("score-grade").textContent = `Grade ${report.grade}`;
  $("result-target").textContent = report.target || "Review";
  $("result-summary").textContent =
    `${report.finding_count} finding(s) across ${report.lines} lines (${report.language})`;

  const bars = $("severity-bars");
  bars.innerHTML = "";
  for (const sev of ["critical", "high", "medium", "low"]) {
    const count = report.by_severity[sev] || 0;
    const chip = document.createElement("span");
    chip.className = "sev-chip";
    chip.innerHTML = `${sev}<b>${count}</b>`;
    bars.appendChild(chip);
  }

  currentFindings = report.findings || [];
  activeSeverity = "all";
  document.querySelectorAll(".filter").forEach((b) =>
    b.classList.toggle("active", b.dataset.sev === "all"));
  renderFindings();
  $("result").scrollIntoView({ behavior: "smooth" });
}

function renderFindings() {
  const tbody = document.querySelector("#findings-table tbody");
  tbody.innerHTML = "";
  const rows = currentFindings.filter(
    (f) => activeSeverity === "all" || f.severity === activeSeverity
  );
  if (!rows.length) {
    const tr = document.createElement("tr");
    tr.innerHTML = `<td colspan="5" style="color:var(--muted)">No findings in this view. Clean pass.</td>`;
    tbody.appendChild(tr);
    return;
  }
  for (const f of rows) {
    const tr = document.createElement("tr");
    const where = f.file ? `${f.file}:${f.line}` : f.line;
    tr.innerHTML =
      `<td><span class="badge ${f.severity}">${f.severity}</span></td>` +
      `<td class="rule">${f.rule_id}</td><td>${where}</td>` +
      `<td>${escapeHTML(f.message)}<div class="fix-line">Fix: ${escapeHTML(f.suggestion)}</div></td>` +
      `<td>${escapeHTML(f.suggestion)}</td>`;
    tbody.appendChild(tr);
  }
}

function escapeHTML(s) {
  const div = document.createElement("div");
  div.textContent = s == null ? "" : String(s);
  return div.innerHTML;
}

document.querySelectorAll(".filter").forEach((btn) =>
  btn.addEventListener("click", () => {
    activeSeverity = btn.dataset.sev;
    document.querySelectorAll(".filter").forEach((b) =>
      b.classList.toggle("active", b === btn));
    renderFindings();
  })
);

async function loadHistory() {
  try {
    const [hist, metrics] = await Promise.all([
      fetch("/api/reviews?limit=20").then((r) => r.json()),
      fetch("/api/metrics").then((r) => r.json()),
    ]);
    const m = $("metrics");
    m.innerHTML =
      `<span>Reviews: <b>${metrics.total_reviews}</b></span>` +
      `<span>Findings: <b>${metrics.total_findings}</b></span>` +
      (metrics.avg_score != null ? `<span>Average score: <b>${metrics.avg_score}</b></span>` : "");
    const ul = $("history");
    ul.innerHTML = "";
    for (const item of hist.reviews) {
      const li = document.createElement("li");
      const date = new Date(item.created_at * 1000).toLocaleString();
      li.innerHTML =
        `<span class="target">${escapeHTML(item.target)}</span>` +
        `<span class="meta">${item.score} · ${item.grade} · ${item.finding_count} findings · ${date}</span>`;
      li.addEventListener("click", async () => {
        const detail = await fetch(`/api/reviews/${item.id}`).then((r) => r.json());
        if (detail.report) renderReport({ target: detail.target, ...detail.report });
      });
      ul.appendChild(li);
    }
  } catch (err) {
    /* history is best-effort */
  }
}

loadHistory();
