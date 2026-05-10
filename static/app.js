const API = 'http://127.0.0.1:5000/api';

// ── Tab Switching ─────────────────────────────────────────────────────────
function showTab(tabId, btn) {
  document.querySelectorAll('.tab-content').forEach(t => t.classList.remove('active'));
  document.querySelectorAll('.tab').forEach(b => b.classList.remove('active'));
  document.getElementById(tabId).classList.add('active');
  btn.classList.add('active');
}

// ══════════════════════════════════════════════════════════════════════════
// PORT SCANNER
// ══════════════════════════════════════════════════════════════════════════

async function startScan() {
  const target    = document.getElementById('target').value.trim();
  const scan_type = document.getElementById('scanType').value;
  const ports     = document.getElementById('portRange').value.trim() || '1-1024';
  const statusEl  = document.getElementById('scanStatus');

  if (!target) {
    setStatus(statusEl, '⚠ Please enter a target IP address or hostname.', 'error');
    return;
  }

  setStatus(statusEl, `🔄 Scanning ${target} on ports ${ports} — please wait...`, 'scanning');
  document.getElementById('resultsSection').style.display = 'none';
  document.getElementById('scanStats').style.display = 'none';

  try {
    const res  = await fetch(`${API}/scan`, {
      method : 'POST',
      headers: { 'Content-Type': 'application/json' },
      body   : JSON.stringify({ target, scan_type, ports })
    });
    const data = await res.json();

    if (data.error) {
      setStatus(statusEl, '❌ Error: ' + data.error, 'error');
      return;
    }

    renderResults(data.results);
    setStatus(statusEl, `✅ Scan complete — ${data.results.length} port(s) found on ${target}.`, 'success');

  } catch (err) {
    setStatus(statusEl, '❌ Cannot connect to backend. Make sure Flask is running: python app.py', 'error');
  }
}

function renderResults(results) {
  const tbody = document.getElementById('resultsBody');
  tbody.innerHTML = '';

  const openCount   = results.filter(r => r.state === 'open').length;
  const closedCount = results.length - openCount;

  // Stats
  document.getElementById('statTotal').textContent  = results.length;
  document.getElementById('statOpen').textContent   = openCount;
  document.getElementById('statClosed').textContent = closedCount;
  document.getElementById('scanStats').style.display = 'flex';

  // Rows
  results.forEach(r => {
    const stateClass = r.state === 'open' ? 'state-open'
                     : r.state === 'filtered' ? 'state-filter'
                     : 'state-closed';
    const tr = document.createElement('tr');
    tr.innerHTML = `
      <td>${r.ip}</td>
      <td><strong>${r.port}</strong></td>
      <td>${r.protocol}</td>
      <td class="${stateClass}">${r.state}</td>
      <td>${r.service}</td>
      <td>${r.product}</td>
    `;
    tbody.appendChild(tr);
  });

  document.getElementById('resultsSection').style.display = 'block';
}

function clearResults() {
  document.getElementById('resultsBody').innerHTML = '';
  document.getElementById('resultsSection').style.display = 'none';
  document.getElementById('scanStats').style.display = 'none';
  const statusEl = document.getElementById('scanStatus');
  setStatus(statusEl, 'Results cleared.', '');
}

function exportCSV() {
  const table = document.getElementById('resultsTable');
  const rows  = Array.from(table.querySelectorAll('tr'));
  const csv   = rows.map(row =>
    Array.from(row.querySelectorAll('th, td'))
        .map(cell => `"${cell.textContent.trim()}"`)
        .join(',')
  ).join('\n');

  const blob = new Blob([csv], { type: 'text/csv' });
  const a    = document.createElement('a');
  a.href     = URL.createObjectURL(blob);
  a.download = `scan_results_${new Date().toISOString().slice(0,10)}.csv`;
  a.click();
}

// ══════════════════════════════════════════════════════════════════════════
// FIREWALL RULES
// ══════════════════════════════════════════════════════════════════════════

async function addRule() {
  const rule = {
    priority : parseInt(document.getElementById('fwPriority').value) || 1,
    action   : document.getElementById('fwAction').value,
    protocol : document.getElementById('fwProto').value,
    src_ip   : document.getElementById('fwSrcIp').value.trim()   || 'any',
    dst_port : document.getElementById('fwDstPort').value.trim() || 'any'
  };

  try {
    const res  = await fetch(`${API}/firewall/add`, {
      method : 'POST',
      headers: { 'Content-Type': 'application/json' },
      body   : JSON.stringify(rule)
    });
    const data = await res.json();

    if (data.error) { alert('Error: ' + data.error); return; }

    // Auto-increment priority for next rule
    document.getElementById('fwPriority').value =
      parseInt(document.getElementById('fwPriority').value) + 1;

    loadRules();
  } catch (err) {
    alert('Cannot connect to backend: ' + err.message);
  }
}

async function loadRules() {
  try {
    const res   = await fetch(`${API}/firewall/rules`);
    const data  = await res.json();
    const tbody = document.getElementById('rulesBody');
    tbody.innerHTML = '';

    if (data.rules.length === 0) {
      tbody.innerHTML = '<tr id="noRulesRow"><td colspan="6" class="empty-msg">No rules yet. Add a rule above.</td></tr>';
      document.getElementById('ruleCount').textContent = '0 rules';
      return;
    }

    document.getElementById('ruleCount').textContent = `${data.rules.length} rule${data.rules.length > 1 ? 's' : ''}`;

    data.rules.forEach((r, i) => {
      const actionClass = r.action === 'allow' ? 'action-allow' : 'action-deny';
      const actionIcon  = r.action === 'allow' ? '✅' : '🚫';
      const tr = document.createElement('tr');
      tr.innerHTML = `
        <td><strong>${r.priority}</strong></td>
        <td class="${actionClass}">${actionIcon} ${r.action.toUpperCase()}</td>
        <td>${r.protocol.toUpperCase()}</td>
        <td>${r.src_ip}</td>
        <td>${r.dst_port}</td>
        <td><button class="btn-remove" onclick="removeRule(${i})">✕</button></td>
      `;
      tbody.appendChild(tr);
    });
  } catch (err) {
    console.error('Could not load rules:', err);
  }
}

// Note: simple index-based removal — clears all and re-adds minus the removed one
async function removeRule(index) {
  const res   = await fetch(`${API}/firewall/rules`);
  const data  = await res.json();
  const rules = data.rules;

  await fetch(`${API}/firewall/clear`, { method: 'POST' });

  for (let i = 0; i < rules.length; i++) {
    if (i === index) continue;
    await fetch(`${API}/firewall/add`, {
      method : 'POST',
      headers: { 'Content-Type': 'application/json' },
      body   : JSON.stringify(rules[i])
    });
  }

  loadRules();
}

async function clearRules() {
  if (!confirm('Clear all firewall rules?')) return;
  await fetch(`${API}/firewall/clear`, { method: 'POST' });
  loadRules();
  document.getElementById('simResult').style.display = 'none';
  drawFlow(null);
}

// ══════════════════════════════════════════════════════════════════════════
// PACKET SIMULATION
// ══════════════════════════════════════════════════════════════════════════

async function simulatePacket() {
  const packet = {
    src_ip  : document.getElementById('simIp').value.trim()   || 'any',
    dst_port: document.getElementById('simPort').value.trim() || 'any',
    protocol: document.getElementById('simProto').value
  };

  try {
    const res  = await fetch(`${API}/firewall/simulate`, {
      method : 'POST',
      headers: { 'Content-Type': 'application/json' },
      body   : JSON.stringify(packet)
    });
    const data = await res.json();

    const el = document.getElementById('simResult');
    el.style.display = 'block';
    el.className     = 'sim-result ' + data.action;
    el.innerHTML     = `
      ${data.action === 'allow' ? '✅ ALLOWED' : '❌ BLOCKED'}
      <div class="sim-rule-detail">${data.rule}</div>
    `;

    drawFlow(data.action);
  } catch (err) {
    alert('Simulation error: ' + err.message);
  }
}

// ══════════════════════════════════════════════════════════════════════════
// CANVAS TRAFFIC FLOW DIAGRAM
// ══════════════════════════════════════════════════════════════════════════

function drawFlow(action) {
  const canvas = document.getElementById('flowCanvas');
  const ctx    = canvas.getContext('2d');
  const W = canvas.width;
  const H = canvas.height;

  ctx.clearRect(0, 0, W, H);

  // Colors
  const colorMap = {
    allow : '#3fb950',
    deny  : '#f85149',
    null  : '#58a6ff'
  };
  const arrowColor = colorMap[action] || colorMap['null'];

  // Node definitions
  const nodes = [
    { x: 90,     y: H / 2, label1: '📦 Packet',  label2: 'Source' },
    { x: W / 2,  y: H / 2, label1: '🛡️ Firewall', label2: 'Rules Engine' },
    { x: W - 90, y: H / 2, label1: action === 'allow' ? '🖥️ Destination' : '🗑️ Dropped',
                             label2: action === 'allow' ? 'Received' : action === 'deny' ? 'Blocked' : '?' }
  ];

  const R = 42;

  // Draw nodes
  nodes.forEach((n, i) => {
    // Circle
    ctx.beginPath();
    ctx.arc(n.x, n.y, R, 0, Math.PI * 2);

    if (i === 1) {
      ctx.fillStyle = '#21262d';
      ctx.strokeStyle = '#58a6ff';
    } else if (action && i === 2) {
      ctx.fillStyle = action === 'allow' ? 'rgba(63,185,80,0.12)' : 'rgba(248,81,73,0.12)';
      ctx.strokeStyle = arrowColor;
    } else {
      ctx.fillStyle = 'rgba(88,166,255,0.08)';
      ctx.strokeStyle = '#58a6ff';
    }

    ctx.lineWidth = 2;
    ctx.fill();
    ctx.stroke();

    // Label
    ctx.fillStyle  = '#e6edf3';
    ctx.font       = 'bold 12px Segoe UI, sans-serif';
    ctx.textAlign  = 'center';
    ctx.textBaseline = 'middle';
    ctx.fillText(n.label1, n.x, n.y - 8);

    ctx.fillStyle  = '#8b949e';
    ctx.font       = '10px Segoe UI, sans-serif';
    ctx.fillText(n.label2, n.x, n.y + 10);
  });

  // Draw arrows between nodes
  if (action) {
    const pairs = [[nodes[0], nodes[1]], [nodes[1], nodes[2]]];
    pairs.forEach(([a, b]) => {
      const startX = a.x + R + 4;
      const endX   = b.x - R - 4;
      const midY   = H / 2;

      ctx.beginPath();
      ctx.moveTo(startX, midY);
      ctx.lineTo(endX,   midY);
      ctx.strokeStyle = arrowColor;
      ctx.lineWidth   = 2.5;
      ctx.setLineDash([]);
      ctx.stroke();

      // Arrowhead
      ctx.beginPath();
      ctx.moveTo(endX,      midY - 7);
      ctx.lineTo(endX + 10, midY);
      ctx.lineTo(endX,      midY + 7);
      ctx.fillStyle = arrowColor;
      ctx.fill();
    });

    // Label on arrow
    ctx.fillStyle    = arrowColor;
    ctx.font         = 'bold 11px Segoe UI, sans-serif';
    ctx.textAlign    = 'center';
    ctx.textBaseline = 'bottom';
    ctx.fillText(action === 'allow' ? 'PASS ✓' : 'BLOCK ✗', W / 2, H / 2 - 16);
  } else {
    // No simulation yet — draw dashed lines
    const pairs = [[nodes[0], nodes[1]], [nodes[1], nodes[2]]];
    pairs.forEach(([a, b]) => {
      ctx.beginPath();
      ctx.moveTo(a.x + R + 4, H / 2);
      ctx.lineTo(b.x - R - 4, H / 2);
      ctx.strokeStyle = '#30363d';
      ctx.lineWidth   = 2;
      ctx.setLineDash([6, 4]);
      ctx.stroke();
      ctx.setLineDash([]);
    });
  }
}

// ── Utility ───────────────────────────────────────────────────────────────
function setStatus(el, msg, type) {
  el.textContent = msg;
  el.className   = 'status-bar' + (type ? ' ' + type : '');
}

// ── Init ──────────────────────────────────────────────────────────────────
window.addEventListener('DOMContentLoaded', () => {
  loadRules();
  drawFlow(null);
});
