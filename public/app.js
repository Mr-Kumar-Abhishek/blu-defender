import { searchThreats } from './core/threat-db.mjs';
import {
  COMMON_OPTIONAL_SERVICES,
  classifyAdvertisement,
  detectAdvertisingFlood,
  auditGattProfile,
  generateSimulatedAttack,
} from './core/ble-analyzer.mjs';
import {
  MAX_BTSNOOP_BYTES,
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
    const parsed = raw ? JSON.parse(raw) : [];
    return Array.isArray(parsed) ? parsed.filter((id) => typeof id === 'string') : [];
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
  if (state.alerts.length > 200) {
    state.alerts.length = 200;
  }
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

  function activateTab(name, updateHash = true) {
    const targetTab = document.querySelector(`.tab[data-tab="${name}"]`);
    const targetPanel = document.getElementById(`panel-${name}`);
    if (!targetTab || !targetPanel) return;
    tabs.forEach((t) => {
      t.classList.remove('active');
      t.setAttribute('aria-selected', 'false');
    });
    panels.forEach((p) => p.classList.remove('active'));
    targetTab.classList.add('active');
    targetTab.setAttribute('aria-selected', 'true');
    targetPanel.classList.add('active');
    if (updateHash && typeof history !== 'undefined' && history.replaceState) {
      history.replaceState(null, '', name === 'cocomo' ? '#cocomo' : '#');
    }
  }

  tabs.forEach((tab) => {
    tab.addEventListener('click', () => activateTab(tab.dataset.tab, true));
  });

  if (window.location.hash === '#cocomo') {
    activateTab('cocomo', false);
  }
  window.addEventListener('hashchange', () => {
    if (window.location.hash === '#cocomo') {
      activateTab('cocomo', false);
    }
  });
}

function initWebBluetooth() {
  const statusEl = document.getElementById('web-bt-status');
  const diagEl = document.getElementById('web-bt-diag');
  const scanBtn = document.getElementById('btn-le-scan');
  const hasBt = typeof navigator !== 'undefined' && 'bluetooth' in navigator;
  const hasScan = hasBt && typeof navigator.bluetooth.requestLEScan === 'function';
  const hasWatchAds = typeof BluetoothDevice !== 'undefined' && 'watchAdvertisements' in BluetoothDevice.prototype;

  let activeScan = null;
  let scanListenerBound = false;
  let packetsSeen = 0;
  const seenDevices = new Map();

  function updateDiag(extra = '') {
    const parts = [
      `Secure Context: ${window.isSecureContext ? 'Yes' : 'No (HTTPS/localhost required)'}`,
      `requestLEScan: ${hasScan ? 'Yes' : 'Disabled'}`,
      `watchAdvertisements: ${hasWatchAds ? 'Yes' : 'No'}`,
      `Packets: ${packetsSeen}`,
      `Devices: ${seenDevices.size}`,
    ];
    if (extra) parts.push(extra);
    diagEl.textContent = parts.join(' · ');
  }

  statusEl.textContent = hasBt
    ? `Web Bluetooth available (GATT Audit: Yes · LE Advertisement Scan: ${hasScan ? 'Ready' : 'Experimental flag off — enable chrome://flags/#enable-experimental-web-platform-features'}).`
    : 'Web Bluetooth unavailable in this browser; Simulator & HCI Forensics remain 100% active.';
  updateDiag();

  if (hasBt && typeof navigator.bluetooth.getAvailability === 'function') {
    navigator.bluetooth.getAvailability().then((available) => {
      updateDiag(`Adapter: ${available ? 'Available' : 'Unavailable/Off'}`);
    }).catch(() => {});
  }

  function handleAdvertisement(ev) {
    const id = ev.device?.id || 'unknown';
    const adv = {
      id,
      name: ev.device?.name || ev.name || '',
      rssi: ev.rssi,
      txPower: ev.txPower,
      manufacturerData: ev.manufacturerData,
      serviceUuids: ev.uuids || [],
      timestamp: Date.now(),
    };
    packetsSeen += 1;
    if (seenDevices.size >= 1000 && !seenDevices.has(id)) {
      seenDevices.delete(seenDevices.keys().next().value);
    }
    seenDevices.set(id, adv);
    state.bleEvents.push(adv);
    if (state.bleEvents.length > 500) state.bleEvents.shift();
    updateDiag(activeScan?.active ? 'Scanning…' : '');

    const cls = classifyAdvertisement(adv);
    if (cls.threatId) {
      addAlert({
        threatId: cls.threatId,
        severity: cls.severity,
        detail: `[${adv.name || id} · ${adv.rssi ?? '?'} dBm] ${cls.reasons.join('; ')}`,
      });
    }
    const flood = detectAdvertisingFlood(state.bleEvents);
    if (flood.detected) {
      addAlert({ threatId: flood.threatId, severity: flood.severity, detail: flood.summary });
    }
  }

  document.getElementById('btn-gatt-audit').addEventListener('click', async () => {
    if (!hasBt) {
      addAlert({ threatId: 'INFO', severity: 'low', detail: 'Web Bluetooth API not supported in this browser.' });
      return;
    }
    try {
      const device = await navigator.bluetooth.requestDevice({
        acceptAllDevices: true,
        optionalServices: COMMON_OPTIONAL_SERVICES,
      });
      const server = await device.gatt.connect();
      const svcs = await server.getPrimaryServices();
      const profile = { deviceName: device.name || device.id, services: [] };
      for (const svc of svcs) {
        try {
          const chars = await svc.getCharacteristics();
          profile.services.push({
            uuid: svc.uuid,
            characteristics: chars.map((c) => ({
              uuid: c.uuid,
              properties: c.properties,
              authenticated: false,
            })),
          });
        } catch {
          profile.services.push({ uuid: svc.uuid, characteristics: [] });
        }
      }
      const audit = auditGattProfile(profile);
      addAlert({
        threatId: audit.findings[0]?.threatId || 'GATT-AUDIT',
        severity: audit.riskLevel,
        detail: `GATT Audit (${audit.deviceName}, ${profile.services.length} service(s)): Risk ${audit.riskScore}/100, ${audit.findings.length} finding(s).`,
      });
    } catch (err) {
      addAlert({ threatId: 'GATT-AUDIT', severity: 'low', detail: `GATT Audit cancelled/failed: ${err.message}` });
    }
  });

  scanBtn.addEventListener('click', async () => {
    if (activeScan && activeScan.active) {
      activeScan.stop();
      activeScan = null;
      scanBtn.textContent = 'Start BLE Sentinel Scan';
      updateDiag('Stopped');
      return;
    }
    if (!window.isSecureContext) {
      addAlert({ threatId: 'BLE-SCAN', severity: 'low', detail: 'Web Bluetooth requires HTTPS or localhost.' });
      return;
    }
    if (!hasScan) {
      addAlert({
        threatId: 'BLE-SCAN',
        severity: 'low',
        detail: 'requestLEScan() is disabled in this browser. Enable chrome://flags/#enable-experimental-web-platform-features in Chrome/Edge, or use "Watch Device Ads" / Simulator.',
      });
      return;
    }
    try {
      if (!scanListenerBound) {
        navigator.bluetooth.addEventListener('advertisementreceived', handleAdvertisement);
        scanListenerBound = true;
      }
      activeScan = await navigator.bluetooth.requestLEScan({
        acceptAllAdvertisements: true,
        keepRepeatedDevices: true,
      });
      scanBtn.textContent = 'Stop BLE Sentinel Scan';
      updateDiag('Scanning…');
      addAlert({
        threatId: 'BLE-SCAN',
        severity: 'low',
        detail: 'BLE Sentinel Scan active (keepRepeatedDevices: true). Listening for nearby advertisements…',
      });
    } catch (err) {
      const hint = err.name === 'NotAllowedError'
        ? 'Permission denied or OS Bluetooth/Location permission disabled.'
        : err.name === 'NotFoundError'
          ? 'No Bluetooth adapter found or adapter is turned off.'
          : err.message;
      addAlert({ threatId: 'BLE-SCAN', severity: 'low', detail: `LE Scan failed (${err.name}): ${hint}` });
    }
  });

  document.getElementById('btn-watch-ads').addEventListener('click', async () => {
    if (!hasBt || !hasWatchAds) {
      addAlert({
        threatId: 'BLE-WATCH',
        severity: 'low',
        detail: 'device.watchAdvertisements() is unavailable in this browser.',
      });
      return;
    }
    try {
      const device = await navigator.bluetooth.requestDevice({
        acceptAllDevices: true,
        optionalServices: COMMON_OPTIONAL_SERVICES,
      });
      device.addEventListener('advertisementreceived', handleAdvertisement);
      await device.watchAdvertisements();
      addAlert({
        threatId: 'BLE-WATCH',
        severity: 'low',
        detail: `Watching advertisements for "${device.name || device.id}".`,
      });
    } catch (err) {
      addAlert({ threatId: 'BLE-WATCH', severity: 'low', detail: `Watch Ads failed: ${err.message}` });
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
    if (file.size > MAX_BTSNOOP_BYTES) {
      document.getElementById('hci-summary').textContent =
        `File too large (${file.size} bytes): max supported size is ${MAX_BTSNOOP_BYTES} bytes.`;
      return;
    }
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

const COCOMO_SLOC_FILES = [
  ['public/app.js', 519],
  ['public/core/ble-analyzer.mjs', 348],
  ['public/core/threat-db.mjs', 346],
  ['public/styles.css', 322],
  ['public/core/btsnoop-parser.mjs', 210],
  ['public/index.html', 191],
  ['tests/blu-defender.test.mjs', 164],
  ['public/core/hardening.mjs', 156],
  ['public/sw.js', 33],
];

function renderCocomoReport() {
  const totalSloc = COCOMO_SLOC_FILES.reduce((s, [, n]) => s + n, 0);
  const ksloc = totalSloc / 1000;
  const A = 2.94;
  const E = 1.0256;
  const C = 3.67;
  const F = 0.3031;

  document.getElementById('cocomo-sloc').textContent = `${totalSloc.toLocaleString()} SLOC`;
  document.getElementById('cocomo-ksloc').textContent = `${ksloc.toFixed(4)} KSLOC`;

  const profiles = [
    ['Nominal Human-Only', 1.0],
    ['Security / Protocol-Analysis', 1.4286],
    ['AI-Tools Calibrated', 0.2586],
  ];

  const matrixBody = document.getElementById('cocomo-matrix-body');
  matrixBody.textContent = '';
  for (const [label, eaf] of profiles) {
    const pm = A * (ksloc ** E) * eaf;
    const hrs = Math.round(pm * 152);
    const tdev = C * (pm ** F);
    const c5 = pm * 5000 * 1.2;
    const c85 = pm * 8500 * 1.2;
    const c12 = pm * 12000 * 1.2;
    const inr = Math.round(c85 * 85);

    if (eaf === 1.0) document.getElementById('cocomo-pm-nom').textContent = `${pm.toFixed(2)} PM`;
    if (eaf === 1.4286) document.getElementById('cocomo-pm-sec').textContent = `${pm.toFixed(2)} PM`;
    if (eaf === 0.2586) document.getElementById('cocomo-pm-ai').textContent = `${pm.toFixed(2)} PM`;

    const tr = document.createElement('tr');
    const cells = [
      label,
      eaf.toFixed(4),
      pm.toFixed(4),
      hrs.toLocaleString(),
      tdev.toFixed(2),
      `$${c5.toLocaleString(undefined, { minimumFractionDigits: 2, maximumFractionDigits: 2 })}`,
      `$${c85.toLocaleString(undefined, { minimumFractionDigits: 2, maximumFractionDigits: 2 })}`,
      `$${c12.toLocaleString(undefined, { minimumFractionDigits: 2, maximumFractionDigits: 2 })}`,
      `₹${inr.toLocaleString()}`,
    ];
    for (const text of cells) {
      const td = document.createElement('td');
      td.textContent = text;
      tr.appendChild(td);
    }
    matrixBody.appendChild(tr);
  }

  const slocBody = document.getElementById('cocomo-sloc-body');
  slocBody.textContent = '';
  for (const [file, count] of COCOMO_SLOC_FILES) {
    const tr = document.createElement('tr');
    const tdFile = document.createElement('td');
    tdFile.textContent = file;
    const tdCount = document.createElement('td');
    tdCount.textContent = String(count);
    tr.append(tdFile, tdCount);
    slocBody.appendChild(tr);
  }
  const totalTr = document.createElement('tr');
  const tdTotalLabel = document.createElement('td');
  tdTotalLabel.textContent = 'Total Measured SLOC';
  const tdTotalVal = document.createElement('td');
  tdTotalVal.textContent = `${totalSloc.toLocaleString()} (${ksloc.toFixed(4)} KSLOC)`;
  totalTr.append(tdTotalLabel, tdTotalVal);
  slocBody.appendChild(totalTr);
}

  renderAlerts();
  renderThreatMatrix();
  renderHardening();
  renderCocomoReport();
  updatePosture();
}

init();
