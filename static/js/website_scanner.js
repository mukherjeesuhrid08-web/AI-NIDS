// website_scanner.js - sends the URL to /api/website-scan and shows the results and history.
const form = document.getElementById('scanForm');
const urlInput = document.getElementById('urlInput');
const permission = document.getElementById('permission');
const scanBtn = document.getElementById('scanBtn');
const errorBox = document.getElementById('errorBox');
const progress = document.getElementById('progress');
const results = document.getElementById('results');
let timer = null;

function showError(msg) { errorBox.innerHTML = '<div class="notice err">' + esc(msg) + '</div>'; }
function clearError() { errorBox.innerHTML = ''; }

function sevBadge(sev) {
  const cls = {Critical: 'b-critical', High: 'b-high', Medium: 'b-medium', Low: 'b-low-sev'}[sev] || 'b-info';
  return '<span class="badge ' + cls + '">' + esc(sev) + '</span>';
}

function startProgress() {
  let seconds = 0;
  document.getElementById('elapsed').textContent = 0;
  progress.hidden = false;
  timer = setInterval(() => { seconds++; document.getElementById('elapsed').textContent = seconds; }, 1000);
}
function stopProgress() { clearInterval(timer); progress.hidden = true; }

// Reads the server answer safely (a logged-out session returns the login page, not JSON).
async function readJson(res) {
  try { return await res.json(); }
  catch (e) { return {error: 'Your session may have expired. Reload the page and log in again.'}; }
}

function renderResult(r) {
  document.getElementById('scoreValue').textContent = r.score;
  const ring = document.getElementById('scoreRing');
  ring.style.setProperty('--pct', r.score);
  ring.className = 'score-ring ' + (r.score >= 80 ? 'good' : r.score >= 60 ? 'fair' : 'poor');
  document.getElementById('rUrl').textContent = r.final_url || r.url;
  document.getElementById('rTime').textContent = r.scan_time;
  document.getElementById('rTotal').textContent = r.total_checks;
  document.getElementById('rPassed').textContent = r.passed;
  document.getElementById('rFailed').textContent = r.failed;
  document.getElementById('rSkipped').textContent = r.skipped;
  for (const s of ['Critical', 'High', 'Medium', 'Low']) {
    document.getElementById('c' + s).textContent = r.severity_counts[s];
  }
  document.getElementById('resultNote').innerHTML = r.note ? '<div class="notice">' + esc(r.note) + '</div>' : '';

  const order = {Critical: 0, High: 1, Medium: 2, Low: 3};
  const failed = r.checks.filter(c => c.status === 'fail').sort((a, b) => order[a.severity] - order[b.severity]);
  document.getElementById('findings').innerHTML = failed.length ? failed.map(c =>
    '<div class="finding s-' + esc(c.severity) + '"><h3>' + sevBadge(c.severity) + esc(c.name) +
    ' <span class="cat">' + esc(c.category) + '</span></h3><p>' + esc(c.detail) + '</p>' +
    '<p class="fix"><strong>How to fix:</strong> ' + esc(c.recommendation) + '</p></div>'
  ).join('') : '<p class="empty-ok">No failed checks. Every check that could run passed.</p>';

  const row = c => '<div class="check-row"><span class="nm">' + esc(c.name) + '</span><span class="dt">' + esc(c.detail) + '</span></div>';
  const passed = r.checks.filter(c => c.status === 'pass');
  const skipped = r.checks.filter(c => c.status === 'skipped');
  document.getElementById('passedList').innerHTML = passed.length ? passed.map(row).join('') : '<p class="sub">No checks passed.</p>';
  document.getElementById('skippedList').innerHTML = skipped.map(row).join('');
  document.getElementById('skippedCard').hidden = skipped.length === 0;
  results.hidden = false;
  results.scrollIntoView({behavior: 'smooth', block: 'start'});
}

form.addEventListener('submit', async (e) => {
  e.preventDefault();
  clearError();
  const url = urlInput.value.trim();
  if (!url) return showError('Enter a website address, for example https://example.com');
  if (!permission.checked) return showError('Tick the box to confirm you own this website or have permission to scan it.');

  scanBtn.disabled = true; scanBtn.textContent = 'Scanning…';
  results.hidden = true;
  startProgress();
  try {
    const res = await fetch('/api/website-scan', {
      method: 'POST', headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({url: url, permission: true})
    });
    const data = await readJson(res);
    if (!res.ok || data.error) showError(data.error || 'The scan could not be completed.');
    else {
      renderResult(data.result);
      if (!data.saved) document.getElementById('resultNote').innerHTML += '<div class="notice">This result could not be saved to the history.</div>';
    }
  } catch (err) {
    showError('Could not reach the server. Check that the app is running and try again.');
  } finally {
    stopProgress();
    scanBtn.disabled = false; scanBtn.textContent = 'Start scan';
    loadHistory();
  }
});

async function loadHistory() {
  const body = document.getElementById('historyRows');
  try {
    const res = await fetch('/api/website-scans');
    const rows = await readJson(res);
    if (!res.ok || !Array.isArray(rows)) throw new Error('bad');
    body.innerHTML = rows.length ? rows.map(r =>
      '<tr><td>' + r.id + '</td><td class="mono">' + esc(r.url) + '</td><td>' + esc(r.scan_date) + '</td><td>' +
      (r.security_score === null ? '–' : r.security_score + ' / 100') + '</td><td>' +
      (r.status === 'Completed' ? '<span class="badge b-resolved">Completed</span>' : '<span class="badge b-high">Failed</span>') +
      '</td><td><button class="btn ghost small" data-id="' + r.id + '">View</button></td></tr>'
    ).join('') : '<tr><td colspan="6" class="empty">No scans yet. Enter a website address above and start a scan.</td></tr>';
  } catch (err) {
    body.innerHTML = '<tr><td colspan="6" class="empty">Could not load the scan history.</td></tr>';
  }
}

document.getElementById('historyRows').addEventListener('click', async (e) => {
  const btn = e.target.closest('button[data-id]');
  if (!btn) return;
  clearError();
  const res = await fetch('/api/website-scans?id=' + encodeURIComponent(btn.dataset.id));
  const data = await readJson(res);
  if (!res.ok) return showError(data.error || 'Could not load that scan.');
  if (data.status === 'Failed') {
    results.hidden = true;
    return showError('This scan did not finish: ' + ((data.findings && data.findings.error) || 'unknown reason'));
  }
  renderResult(data.findings);
});

loadHistory();
