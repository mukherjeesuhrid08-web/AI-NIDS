// detection.js - sends the form values to /api/predict and shows the result.
const PRESETS = {
  normal: {"Destination Port":443,"Flow Duration":1200000,"Total Fwd Packets":12,"Total Backward Packets":10,"Total Length of Fwd Packets":3200,"Total Length of Bwd Packets":8400,"Flow Bytes/s":9666,"Flow Packets/s":18,"Fwd Packet Length Mean":266,"Bwd Packet Length Mean":840,"SYN Flag Count":1,"ACK Flag Count":2},
  scan:   {"Destination Port":3389,"Flow Duration":900,"Total Fwd Packets":1,"Total Backward Packets":0,"Total Length of Fwd Packets":0,"Total Length of Bwd Packets":0,"Flow Bytes/s":0,"Flow Packets/s":2222,"Fwd Packet Length Mean":0,"Bwd Packet Length Mean":0,"SYN Flag Count":1,"ACK Flag Count":0},
  dos:    {"Destination Port":80,"Flow Duration":80000,"Total Fwd Packets":1500,"Total Backward Packets":1,"Total Length of Fwd Packets":30000,"Total Length of Bwd Packets":0,"Flow Bytes/s":375000,"Flow Packets/s":18750,"Fwd Packet Length Mean":20,"Bwd Packet Length Mean":0,"SYN Flag Count":2,"ACK Flag Count":0}
};

document.querySelectorAll('[data-preset]').forEach(btn => btn.addEventListener('click', () => {
  const p = PRESETS[btn.dataset.preset];
  document.querySelectorAll('.feat').forEach(i => { i.value = p[i.dataset.name]; });
}));

document.getElementById('predictBtn').addEventListener('click', async () => {
  const body = {src_ip: src_ip.value, dst_ip: dst_ip.value, protocol: protocol.value};
  document.querySelectorAll('.feat').forEach(i => { body[i.dataset.name] = i.value; });
  const res = await fetch('/api/predict', {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(body)});
  const d = await res.json();
  const out = document.getElementById('result');
  if (!res.ok) { out.innerHTML = '<div class="notice err">' + esc(d.error) + '</div>'; return; }
  const bad = d.label === 'Suspicious';
  out.innerHTML = `<div class="card result ${bad ? 'bad' : ''}"><h2>${badge(d.label)} ${bad ? esc(d.category) : 'No attack pattern matched'}</h2>
    <p>Risk score: <strong>${d.risk_score}</strong> / 100${d.severity ? ' · Severity ' + badge(d.severity) : ''}</p>
    <div class="risk-bar"><div style="width:${d.risk_score}%;background:${bad ? 'var(--red)' : 'var(--green)'}"></div></div>
    <p class="sub">This is a model estimate, not proof of an attack.${bad ? ' An alert was created on the Security alerts page.' : ''}</p></div>`;
});
