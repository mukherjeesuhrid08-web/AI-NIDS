// dashboard.js - loads /api/dashboard and draws the cards and charts.
let timeChart, distChart;

async function loadDashboard() {
  const res = await fetch('/api/dashboard');
  const d = await res.json();
  document.getElementById('total').textContent = d.stats.total;
  document.getElementById('attacks').textContent = d.stats.suspicious;
  document.getElementById('normalPct').textContent = d.stats.normal_pct + '%';
  document.getElementById('susPct').textContent = d.stats.suspicious_pct + '%';

  document.getElementById('modelDot').className = 'dot' + (d.model_trained ? '' : ' off');
  document.getElementById('modelText').textContent = d.model_trained ? 'Detection model loaded' : 'Model not trained. Run python ml/train_model.py';
  document.getElementById('sourceText').textContent = d.sources.map(s => s.data_source + ': ' + s.n).join(' · ');
  document.getElementById('notice').innerHTML = d.stats.total === 0
    ? '<div class="notice">No data yet. Click "Load demo data" to analyze 300 synthetic sample flows with the model.</div>' : '';

  document.getElementById('recent').innerHTML = d.recent.length ? d.recent.map(a =>
    `<tr><td>${a.id}</td><td class="mono">${esc(a.src_ip)}</td><td>${esc(a.attack_type)}</td><td>${badge(a.severity)}</td><td>${esc(a.detected_at)}</td></tr>`
  ).join('') : '<tr><td colspan="5" class="empty">No alerts yet</td></tr>';

  const labels = d.timeline.map(t => t.hour.slice(5).replace('T', ' ') + ':00');
  const opts = {responsive: true, maintainAspectRatio: false, plugins: {legend: {labels: {color: '#8394b3'}}},
    scales: {x: {ticks: {color: '#8394b3'}, grid: {color: '#1d2c4a'}}, y: {ticks: {color: '#8394b3'}, grid: {color: '#1d2c4a'}}}};
  if (timeChart) timeChart.destroy();
  timeChart = new Chart(document.getElementById('timeChart'), {type: 'line', options: opts, data: {labels, datasets: [
    {label: 'Normal', data: d.timeline.map(t => t.normal), borderColor: '#22c55e', tension: .3},
    {label: 'Suspicious', data: d.timeline.map(t => t.suspicious), borderColor: '#ef4444', tension: .3}]}});
  if (distChart) distChart.destroy();
  distChart = new Chart(document.getElementById('distChart'), {type: 'doughnut',
    options: {responsive: true, maintainAspectRatio: false, plugins: {legend: {labels: {color: '#8394b3'}}}},
    data: {labels: d.distribution.map(x => x.attack_type), datasets: [{data: d.distribution.map(x => x.n),
      backgroundColor: ['#ef4444', '#f59e0b', '#3b8bff', '#22d3ee', '#a78bfa'], borderColor: '#0e1729'}]}});
}

document.getElementById('demoBtn').addEventListener('click', async () => {
  const btn = document.getElementById('demoBtn');
  btn.disabled = true; btn.textContent = 'Loading…';
  const res = await fetch('/api/demo/load', {method: 'POST'});
  const data = await res.json();
  btn.disabled = false; btn.textContent = 'Load demo data';
  if (!res.ok) document.getElementById('notice').innerHTML = '<div class="notice err">' + esc(data.error) + '</div>';
  else loadDashboard();
});
loadDashboard();
