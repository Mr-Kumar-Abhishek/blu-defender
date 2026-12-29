import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import {
  ATTACK_CATEGORIES,
  THREAT_CATALOG,
  getAttackCategories,
  getThreatById,
  searchThreats,
} from '../public/core/threat-db.mjs';
import {
  COMPANY_IDS,
  COMMON_OPTIONAL_SERVICES,
  classifyAdvertisement,
  detectAdvertisingFlood,
  auditGattProfile,
  generateSimulatedAttack,
} from '../public/core/ble-analyzer.mjs';
import {
  parseBtsnoop,
  analyzeHciRecords,
  buildSyntheticBtsnoop,
} from '../public/core/btsnoop-parser.mjs';
import {
  HARDENING_PROFILES,
  getHardeningProfile,
  calculatePostureScore,
  exportIncidentReport,
} from '../public/core/hardening.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

test('threat-db: covers all 5 categories, >= 16 threats, KNOB & HID injection', () => {
  assert.ok(THREAT_CATALOG.length >= 16);
  const cats = getAttackCategories();
  assert.deepEqual(cats, ATTACK_CATEGORIES);
  for (const cat of ATTACK_CATEGORIES) {
    assert.ok(THREAT_CATALOG.some((t) => t.category === cat), `Missing category ${cat}`);
  }
  const knob = getThreatById('KNOB');
  assert.ok(knob && knob.cves.includes('CVE-2019-9506'));
  const hid = searchThreats('CVE-2023-45866');
  assert.equal(hid.length, 1);
  assert.equal(hid[0].id, 'HID-INJECTION');
});

test('ble-analyzer: classifies Apple spam, Swift Pair, Fast Pair, trackers, and benign', () => {
  const apple = classifyAdvertisement({
    rssi: -45,
    manufacturerData: { [COMPANY_IDS.APPLE]: [0x0f, 0x05, 0xc1] },
  });
  assert.equal(apple.threatId, 'BLE-SPAM-APPLE');

  const swift = classifyAdvertisement({
    rssi: -50,
    manufacturerData: { [COMPANY_IDS.MICROSOFT]: [0x03, 0x00] },
  });
  assert.equal(swift.classification, 'ble-spam-swift-pair');

  const fast = classifyAdvertisement({
    rssi: -50,
    serviceUuids: ['0000fe2c-0000-1000-8000-00805f9b34fb'],
  });
  assert.equal(fast.classification, 'ble-spam-fast-pair');

  const airtag = classifyAdvertisement({
    rssi: -55,
    manufacturerData: { [COMPANY_IDS.APPLE]: [0x12, 0x19] },
  });
  assert.equal(airtag.classification, 'tracker-airtag');

  const tile = classifyAdvertisement({ rssi: -60, serviceUuids: ['feed'] });
  assert.equal(tile.classification, 'tracker-tile');

  const smartTag = classifyAdvertisement({ rssi: -60, serviceUuids: ['fd5a'] });
  assert.equal(smartTag.classification, 'tracker-smarttag');

  const benign = classifyAdvertisement({ rssi: -70, name: 'HeartRate', serviceUuids: ['180d'] });
  assert.equal(benign.classification, 'benign');
  assert.equal(benign.threatId, null);
});

test('ble-analyzer: handles WebIDL BluetoothManufacturerDataMap-like objects and DataView with byteOffset', () => {
  const backing = new Uint8Array([0xff, 0xff, 0x0f, 0x05, 0xc1, 0x12, 0x19]);
  const appleSpamView = new DataView(backing.buffer, 2, 3);
  const airTagView = new DataView(backing.buffer, 5, 2);

  const webIdlMapSpam = {
    get(id) {
      return id === COMPANY_IDS.APPLE ? appleSpamView : undefined;
    },
  };
  const spamCls = classifyAdvertisement({ rssi: -45, manufacturerData: webIdlMapSpam });
  assert.equal(spamCls.threatId, 'BLE-SPAM-APPLE');

  const webIdlMapAirTag = {
    get(id) {
      return id === COMPANY_IDS.APPLE ? airTagView : undefined;
    },
  };
  const tagCls = classifyAdvertisement({ rssi: -55, manufacturerData: webIdlMapAirTag });
  assert.equal(tagCls.classification, 'tracker-airtag');

  for (const svc of [0x1812, 0x180a, 0x180f, 0xfe59]) {
    assert.ok(COMMON_OPTIONAL_SERVICES.includes(svc), `Missing optional service 0x${svc.toString(16)}`);
  }
});

test('ble-analyzer: detects advertising floods, audits GATT HID, and simulates attacks', () => {
  const now = 10000;
  const burst = Array.from({ length: 18 }, (_, i) => ({
    id: `AA:BB:CC:00:00:${i.toString(16).padStart(2, '0')}`,
    timestamp: now + i * 100,
  }));
  const flood = detectAdvertisingFlood(burst);
  assert.equal(flood.detected, true);
  assert.equal(flood.threatId, 'BLE-CONN-FLOOD');

  const simGatt = generateSimulatedAttack('gatt-unauth-hid');
  const audit = auditGattProfile(simGatt.profile);
  assert.ok(audit.riskScore >= 50);
  assert.ok(audit.findings.some((f) => f.threatId === 'BADBT-SPOOF'));

  const cleanAudit = auditGattProfile({
    deviceName: 'Safe Sensor',
    services: [{ uuid: '180f', characteristics: [{ uuid: '2a19', properties: { read: true }, authenticated: true }] }],
  });
  assert.equal(cleanAudit.riskScore, 0);
});

test('btsnoop-parser: detects KNOB, unauthenticated HID injection, HCI flood, and clean captures', () => {
  const knob = analyzeHciRecords(parseBtsnoop(buildSyntheticBtsnoop('knob')).records);
  assert.ok(knob.findings.some((f) => f.threatId === 'KNOB' && f.cve === 'CVE-2019-9506'));

  const hid = analyzeHciRecords(parseBtsnoop(buildSyntheticBtsnoop('hid-injection')).records);
  assert.ok(hid.findings.some((f) => f.threatId === 'HID-INJECTION' && f.cve === 'CVE-2023-45866'));

  const flood = analyzeHciRecords(parseBtsnoop(buildSyntheticBtsnoop('hci-flood')).records);
  assert.ok(flood.findings.some((f) => f.threatId === 'BRAKTOOTH'));

  const clean = analyzeHciRecords(parseBtsnoop(buildSyntheticBtsnoop('clean')).records);
  assert.equal(clean.findings.length, 0);

  assert.throws(() => parseBtsnoop(new Uint8Array([1, 2, 3, 4])), /Invalid btsnoop/);
  assert.throws(() => parseBtsnoop(buildSyntheticBtsnoop('clean'), { maxBytes: 10 }), /maximum allowed size/);
  assert.throws(() => parseBtsnoop(buildSyntheticBtsnoop('clean'), { maxRecords: 1 }), /maximum record limit/);
});

test('hardening: profiles, posture score bounds, and JSON/Markdown report export', () => {
  assert.deepEqual(Object.keys(HARDENING_PROFILES).sort(), ['android', 'ios', 'linux', 'macos', 'windows']);
  const linux = getHardeningProfile('linux');
  assert.match(linux.scriptOrConfig, /MinEncryptionKeySize = 16/);

  const fullIds = linux.checklist.map((c) => c.id);
  const perfect = calculatePostureScore([], fullIds, 'linux');
  assert.equal(perfect.score, 100);
  assert.equal(perfect.grade, 'A');

  const degraded = calculatePostureScore(
    [{ severity: 'critical', threatId: 'KNOB', detail: 'Key size 1' }],
    [],
    'linux',
  );
  assert.ok(degraded.score >= 0 && degraded.score <= 100);
  assert.equal(degraded.grade, 'F');

  const md = exportIncidentReport({
    platform: 'linux',
    findings: [{ severity: 'critical', threatId: 'KNOB', detail: 'Key size 1\n| injected | row' }],
  }, 'markdown');
  assert.match(md, /# Blu-Defender Incident & Posture Report/);
  assert.match(md, /KNOB/);
  assert.doesNotMatch(md, /Key size 1\n/);
  assert.match(md, /\\\| injected \\\| row/);

  const json = JSON.parse(exportIncidentReport({ platform: 'linux', findings: [] }, 'json'));
  assert.equal(json.tool, 'Blu-Defender PWA');
});

test('PWA & engineering docs integrity: zero-CDN CSP, valid manifest, SW cache, and docs present', async () => {
  const html = await fs.readFile(path.join(ROOT, 'public/index.html'), 'utf8');
  assert.match(html, /Content-Security-Policy/);
  assert.match(html, /id="cocomo"/);
  assert.match(html, /COCOMO II\.2000/);
  assert.doesNotMatch(html, /https?:\/\//i);

  const manifest = JSON.parse(await fs.readFile(path.join(ROOT, 'public/manifest.webmanifest'), 'utf8'));
  assert.equal(manifest.display, 'standalone');

  const sw = await fs.readFile(path.join(ROOT, 'public/sw.js'), 'utf8');
  for (const mod of ['threat-db.mjs', 'ble-analyzer.mjs', 'btsnoop-parser.mjs', 'hardening.mjs']) {
    assert.ok(sw.includes(mod), `Service worker missing ${mod}`);
  }

  for (const doc of ['docs/README.md', 'docs/sdlc.md', 'docs/sdd.md', 'docs/agile-sprints.md', 'docs/cocomo-2000-report.md']) {
    const content = await fs.readFile(path.join(ROOT, doc), 'utf8');
    assert.ok(content.trim().length > 100, `Doc ${doc} is empty or too short`);
  }
});
