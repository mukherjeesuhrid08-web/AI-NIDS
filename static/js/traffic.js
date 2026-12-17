// traffic.js - traffic table, filters, and the Start/Stop monitoring (sample replay) button.
let timer = null;

async function loadTraffic() {
  const p = new URLSearchParams({q: q.value, protocol: protocol.value, status: status.value});
  const rows = await (await fetch('/api/traffic?' + p)).json();
  document.getElementById('rows').innerHTML = rows.length ? rows.map(r =>
    `<tr><td class="mono">${esc(r.src_ip)}</td><td class="mono">${esc(r.dst_ip)}</td><td>${esc(r.protocol)}</td><td>${r.dst_port}</td>
     <td>${r.packet_size}</td><td>${esc(r.timestamp)}</td><td>${badge(r.status)}</td><td>${r.risk_score ?? ''}</td><td>${esc(r.data_source)}</td></tr>`
  ).join('') : '<tr><td colspan="9" class="empty">No traffic yet. Start monitoring, or load demo data on the dashboard.</td></tr>';
}

async function replay() {
  const res = await fetch('/api/monitor/replay', {method: 'POST'});
  if (!res.ok) {
    stopMonitoring();
    document.getElementById('notice').innerHTML = '<div class="notice err">' + esc((await res.json()).error) + '</div>';
    return;
  }
  loadTraffic();
}
function stopMonitoring() {
  clearInterval(timer); timer = null;
  startBtn.textContent = 'Start monitoring'; startBtn.className = 'btn green';
}
startBtn.addEventListener('click', () => {
  if (timer) return stopMonitoring();
  startBtn.textContent = 'Stop monitoring'; startBtn.className = 'btn';
  replay(); timer = setInterval(replay, 5000);
});
[q, protocol, status].forEach(el => el.addEventListener('input', loadTraffic));
loadTraffic();
