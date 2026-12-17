// alerts.js - alert table, search/filter, details popup, mark as resolved.
async function loadAlerts() {
  const p = new URLSearchParams({q: q.value, severity: severity.value, status: status.value});
  const rows = await (await fetch('/api/alerts?' + p)).json();
  document.getElementById('rows').innerHTML = rows.length ? rows.map(a =>
    `<tr><td>${a.id}</td><td class="mono">${esc(a.src_ip)}</td><td>${esc(a.attack_type)}</td><td>${badge(a.severity)}</td>
     <td>${esc(a.detected_at)}</td><td>${badge(a.status)}</td>
     <td class="actions"><button class="btn ghost small" onclick="showDetail(${a.id})">Details</button>
     ${a.status !== 'Resolved' ? `<button class="btn small" onclick="resolveAlert(${a.id})">Mark resolved</button>` : ''}</td></tr>`
  ).join('') : '<tr><td colspan="7" class="empty">No alerts match. Analyze traffic to generate alerts.</td></tr>';
}
async function resolveAlert(id) { await fetch(`/api/alerts/${id}/resolve`, {method: 'POST'}); loadAlerts(); }
async function showDetail(id) {
  const a = await (await fetch('/api/alerts/' + id)).json();
  document.getElementById('detail').innerHTML = `<dt>Alert ID</dt><dd>${a.id}</dd><dt>Source IP</dt><dd>${esc(a.src_ip)}</dd>
    <dt>Destination IP</dt><dd>${esc(a.dst_ip)}</dd><dt>Protocol</dt><dd>${esc(a.protocol)} (port ${a.dst_port})</dd>
    <dt>Packet size</dt><dd>${a.packet_size} bytes</dd><dt>Attack type</dt><dd>${esc(a.attack_type)}</dd>
    <dt>Risk score</dt><dd>${a.risk_score} / 100</dd><dt>Severity</dt><dd>${badge(a.severity)}</dd>
    <dt>Detected</dt><dd>${esc(a.detected_at)}</dd><dt>Status</dt><dd>${badge(a.status)}</dd><dt>Data origin</dt><dd>${esc(a.data_source)}</dd>`;
  modal.classList.add('open');
}
closeModal.addEventListener('click', () => modal.classList.remove('open'));
[q, severity, status].forEach(el => el.addEventListener('input', loadAlerts));
loadAlerts();
