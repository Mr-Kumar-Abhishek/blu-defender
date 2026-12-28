import { searchThreats } from './core/threat-db.mjs';
import {
  classifyAdvertisement,
  detectAdvertisingFlood,
  auditGattProfile,
  generateSimulatedAttack,
} from './core/ble-analyzer.mjs';
import {
  parseBtsnoop,
  analyzeHciRecords,
  buildSyntheticBtsnoop,
} from './core/btsnoop-parser.mjs';
import {
  getHardeningProfile,
  calculatePostureScore,
  exportIncidentReport,
} from './core/hardening.mjs';

const STORAGE_KEY = 'blu-defender-checklist-v1';

const state = {
  alerts: [],
  bleEvents: [],
  platform: 'linux',
  completedChecklistIds: loadChecklist(),
};

function loadChecklist() {
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    return raw ? JSON.parse(raw) : [];
  } catch {
    return [];
  }
}

function saveChecklist() {
  try {
    localStorage.setItem(STORAGE_KEY, JSON.stringify(state.completedChecklistIds));
  } catch {
    // Ignore storage quota errors
  }
}

function addAlert(alert) {
  state.alerts.unshift({
    ...alert,
    timestamp: new Date().toISOString(),
  });
  renderAlerts();
  updatePosture();
}

function updatePosture() {
  const posture = calculatePostureScore(state.alerts, state.completedChecklistIds, state.platform);
  const el = document.getElementById('posture-score');
  el.textContent = `${posture.score}/100 (${posture.grade})`;
  renderReportPreview();
}

function renderAlerts() {
  const feed = document.getElementById('alert-feed');
  const count = document.getElementById('alert-count');
  count.textContent = String(state.alerts.length);
  feed.textContent = '';

  if (state.alerts.length === 0) {
    feed.textContent = 'No alerts detected yet. Run a scan, GATT audit, or simulation.';
    return;
  }

  for (const item of state.alerts.slice(0, 40)) {
    const div = document.createElement('div');
    div.className = `alert-item ${item.severity || 'info'}`;

    const badge = document.createElement('span');
    badge.className = 'badge';
    badge.textContent = `${item.severity || 'info'} · ${item.threatId || 'INFO'}`;

    const msg = document.createElement('p');
    msg.textContent = item.detail || '';

    const meta = document.createElement('small');
    meta.className = 'muted';
    meta.textContent = item.timestamp || '';

    div.append(badge, msg, meta);
    feed.appendChild(div);
  }
}

function renderThreatMatrix() {
  const query = document.getElementById('threat-search').value;
  const category = document.getElementById('threat-category').value;
  const severity = document.getElementById('threat-severity').value;
  const list = document.getElementById('threat-list');
  list.textContent = '';

  const items = searchThreats(query, { category, severity });
  for (const t of items) {
    const card = document.createElement('div');
    card.className = 'threat-card';

    const badge = document.createElement('span');
    badge.className = 'badge';
    badge.textContent = `${t.severity} · ${t.protocol} · CVSS ${t.cvss}`;

    const h3 = document.createElement('h3');
    h3.textContent = t.name;

    const cves = document.createElement('p');
    cves.className = 'muted';
    cves.textContent = `CVEs: ${t.cves.join(', ')}`;

    const summary = document.createElement('p');
    summary.textContent = t.summary;

    const mit = document.createElement('p');
    mit.className = 'muted';
    mit.textContent = `Mitigation: ${t.mitigations[0] || ''}`;

    card.append(badge, h3, cves, summary, mit);
    list.appendChild(card);
  }
}

function renderHardening() {
  const profile = getHardeningProfile(state.platform);
  document.getElementById('hardening-summary').textContent = profile.summary;
  document.getElementById('hardening-config').textContent = profile.scriptOrConfig;

  const box = document.getElementById('hardening-checklist');
  box.textContent = '';
  for (const item of profile.checklist) {
    const row = document.createElement('label');
    row.className = 'check-row';

    const cb = document.createElement('input');
    cb.type = 'checkbox';
    cb.checked = state.completedChecklistIds.includes(item.id);
    cb.addEventListener('change', () => {
      if (cb.checked) {
        if (!state.completedChecklistIds.includes(item.id)) {
          state.completedChecklistIds.push(item.id);
        }
      } else {
        state.completedChecklistIds = state.completedChecklistIds.filter((id) => id !== item.id);
      }
      saveChecklist();
      updatePosture();
    });

    const text = document.createElement('span');
    text.textContent = `${item.label} (${item.impact})`;
    row.append(cb, text);
    box.appendChild(row);
  }
}

function renderReportPreview() {
  const md = exportIncidentReport(
    { platform: state.platform, findings: state.alerts, completedChecklistIds: state.completedChecklistIds },
    'markdown',
  );
  document.getElementById('report-preview').textContent = md;
}

function runHciBuffer(buffer, label) {
  const summaryEl = document.getElementById('hci-summary');
  const findingsEl = document.getElementById('hci-findings');
  findingsEl.textContent = '';
  try {
    const parsed = parseBtsnoop(buffer);
    const analysis = analyzeHciRecords(parsed.records);
    summaryEl.textContent = `${label}: ${analysis.summary}`;
    for (const f of analysis.findings) {
      addAlert({ threatId: f.threatId, severity: f.severity, detail: `[HCI] ${f.detail}` });
      const div = document.createElement('div');
      div.className = `alert-item ${f.severity}`;
      div.textContent = `[${f.severity.toUpperCase()}] ${f.threatId} (${f.cve}): ${f.detail}`;
      findingsEl.appendChild(div);
    }
  } catch (err) {
    summaryEl.textContent = `Parse error: ${err.message}`;
  }
}

function initTabs() {
  const tabs = document.querySelectorAll('.tab');
  const panels = document.querySelectorAll('.panel');
  tabs.forEach((tab) => {
    tab.addEventListener('click', () => {
      tabs.forEach((t) => t.classList.remove('active'));
      panels.forEach((p) => p.classList.remove('active'));
      tab.classList.add('active');
      document.getElementById(`panel-${tab.dataset.tab}`).classList.add('active');
    });
  });
}

function initWebBluetooth() {
  const statusEl = document.getElementById('web-bt-status');
  const hasBt = typeof navigator !== 'undefined' && 'bluetooth' in navigator;
  const hasScan = hasBt && typeof navigator.bluetooth.requestLEScan === 'function';
  statusEl.textContent = hasBt
    ? `Web Bluetooth available (GATT Audit: Yes · LE Advertisement Scan: ${hasScan ? 'Yes' : 'Experimental flag off'}).`
    : 'Web Bluetooth unavailable in this browser; Simulator & HCI Forensics remain 100% active.';

  document.getElementById('btn-gatt-audit').addEventListener('click', async () => {
    if (!hasBt) {
      addAlert({ threatId: 'INFO', severity: 'low', detail: 'Web Bluetooth API not supported in this browser.' });
      return;
    }
    try {
      const device = await navigator.bluetooth.requestDevice({ acceptAllDevices: true });
      const server = await device.gatt.connect();
      const svcs = await server.getPrimaryServices();
      const profile = { deviceName: device.name || device.id, services: [] };
      for (const svc of svcs) {
        const chars = await svc.getCharacteristics();
        profile.services.push({
          uuid: svc.uuid,
          characteristics: chars.map((c) => ({
            uuid: c.uuid,
            properties: c.properties,
            authenticated: false,
          })),
        });
      }
      const audit = auditGattProfile(profile);
      addAlert({
        threatId: audit.findings[0]?.threatId || 'GATT-AUDIT',
        severity: audit.riskLevel,
        detail: `GATT Audit (${audit.deviceName}): Risk ${audit.riskScore}/100, ${audit.findings.length} finding(s).`,
      });
    } catch (err) {
      addAlert({ threatId: 'GATT-AUDIT', severity: 'low', detail: `GATT Audit cancelled/failed: ${err.message}` });
    }
  });

  document.getElementById('btn-le-scan').addEventListener('click', async () => {
    if (!hasScan) {
      addAlert({
        threatId: 'BLE-SCAN',
        severity: 'low',
        detail: 'Experimental requestLEScan() is unavailable; enable chrome://flags/#enable-experimental-web-platform-features or use Simulator.',
      });
      return;
    }
    try {
      await navigator.bluetooth.requestLEScan({ acceptAllAdvertisements: true });
      navigator.bluetooth.addEventListener('advertisementreceived', (ev) => {
        const adv = {
          id: ev.device?.id || 'unknown',
          name: ev.device?.name || ev.name || '',
          rssi: ev.rssi,
          txPower: ev.txPower,
          manufacturerData: ev.manufacturerData,
          serviceUuids: ev.uuids || [],
          timestamp: Date.now(),
        };
        state.bleEvents.push(adv);
        const cls = classifyAdvertisement(adv);
        if (cls.threatId) {
          addAlert({ threatId: cls.threatId, severity: cls.severity, detail: cls.reasons.join('; ') });
        }
        const flood = detectAdvertisingFlood(state.bleEvents);
        if (flood.detected) {
          addAlert({ threatId: flood.threatId, severity: flood.severity, detail: flood.summary });
        }
      });
    } catch (err) {
      addAlert({ threatId: 'BLE-SCAN', severity: 'low', detail: `LE Scan error: ${err.message}` });
    }
  });
}

function downloadFile(filename, content, mime) {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}

function init() {
  initTabs();
  initWebBluetooth();

  document.getElementById('btn-clear-alerts').addEventListener('click', () => {
    state.alerts = [];
    state.bleEvents = [];
    renderAlerts();
    updatePosture();
  });

  document.querySelectorAll('.sim-btn').forEach((btn) => {
    btn.addEventListener('click', () => {
      const sim = generateSimulatedAttack(btn.dataset.sim);
      if (sim.kind === 'gatt') {
        const audit = auditGattProfile(sim.profile);
        addAlert({
          threatId: audit.findings[0]?.threatId || 'GATT',
          severity: audit.riskLevel,
          detail: `[SIM] GATT Audit (${audit.deviceName}): Risk ${audit.riskScore}/100 — ${audit.findings[0]?.detail || ''}`,
        });
      } else {
        const cls = classifyAdvertisement(sim.event);
        addAlert({
          threatId: cls.threatId || 'SIM',
          severity: cls.severity,
          detail: `[SIM] ${cls.reasons.join('; ')} — ${cls.recommendedAction}`,
        });
      }
    });
  });

  document.getElementById('btsnoop-file').addEventListener('change', async (ev) => {
    const file = ev.target.files?.[0];
    if (!file) return;
    runHciBuffer(await file.arrayBuffer(), file.name);
  });

  document.querySelectorAll('.sample-hci-btn').forEach((btn) => {
    btn.addEventListener('click', () => {
      const buf = buildSyntheticBtsnoop(btn.dataset.sample);
      runHciBuffer(buf, `sample-${btn.dataset.sample}.log`);
    });
  });

  ['threat-search', 'threat-category', 'threat-severity'].forEach((id) => {
    document.getElementById(id).addEventListener('input', renderThreatMatrix);
  });

  document.getElementById('platform-select').addEventListener('change', (ev) => {
    state.platform = ev.target.value;
    renderHardening();
    updatePosture();
  });

  document.getElementById('btn-copy-config').addEventListener('click', () => {
    navigator.clipboard?.writeText(getHardeningProfile(state.platform).scriptOrConfig);
  });

  document.getElementById('btn-export-md').addEventListener('click', () => {
    const md = exportIncidentReport(
      { platform: state.platform, findings: state.alerts, completedChecklistIds: state.completedChecklistIds },
      'markdown',
    );
    downloadFile('blu-defender-report.md', md, 'text/markdown');
  });

  document.getElementById('btn-export-json').addEventListener('click', () => {
    const json = exportIncidentReport(
      { platform: state.platform, findings: state.alerts, completedChecklistIds: state.completedChecklistIds },
      'json',
    );
    downloadFile('blu-defender-report.json', json, 'application/json');
  });

  if ('serviceWorker' in navigator) {
    navigator.serviceWorker.register('./sw.js').catch(() => {});
  }

  renderAlerts();
  renderThreatMatrix();
  renderHardening();
  updatePosture();
}

init();
