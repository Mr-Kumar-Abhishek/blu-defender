/**
 * Blu-Defender BLE Advertisement & GATT Security Analyzer
 * Pure zero-DOM ES module for classifying BLE spam, trackers, spoofing, and GATT risks.
 */

export const COMPANY_IDS = Object.freeze({
  APPLE: 0x004c,
  MICROSOFT: 0x0006,
  SAMSUNG: 0x0075,
  GOOGLE: 0x00e0,
});

export const COMMON_OPTIONAL_SERVICES = Object.freeze([
  0x1800,
  0x1801,
  0x180a,
  0x180d,
  0x180f,
  0x1812,
  0xfe2c,
  0xfe59,
  0xfeed,
  0xfd5a,
  '8ec90001-f315-4f60-9fb8-838830daea50',
]);

function toByteArray(input) {
  if (!input) return [];
  if (input instanceof Uint8Array) return Array.from(input);
  if (ArrayBuffer.isView(input)) {
    return Array.from(new Uint8Array(input.buffer, input.byteOffset, input.byteLength));
  }
  if (input instanceof ArrayBuffer) return Array.from(new Uint8Array(input));
  if (Array.isArray(input)) return input.map((v) => Number(v) & 0xff);
  if (typeof input === 'string') {
    const clean = input.replace(/[^0-9a-fA-F]/g, '');
    const bytes = [];
    for (let i = 0; i + 1 < clean.length; i += 2) {
      bytes.push(parseInt(clean.slice(i, i + 2), 16));
    }
    return bytes;
  }
  return [];
}

function normalizeUuid(uuid) {
  return String(uuid || '').trim().toLowerCase().replace(/^0x/, '');
}

function hasServiceUuid(serviceUuids, shortHex) {
  const target = normalizeUuid(shortHex);
  return (serviceUuids || []).some((u) => {
    const norm = normalizeUuid(u);
    return norm === target || norm.startsWith(`0000${target}-`);
  });
}

function getManufacturerBytes(manufacturerData, companyId) {
  if (!manufacturerData) return [];
  if (typeof manufacturerData.get === 'function') {
    return toByteArray(manufacturerData.get(companyId));
  }
  const keyHex = `0x${companyId.toString(16).padStart(4, '0')}`;
  const raw =
    manufacturerData[companyId] ??
    manufacturerData[String(companyId)] ??
    manufacturerData[keyHex] ??
    manufacturerData[keyHex.toUpperCase()];
  return toByteArray(raw);
}

export function classifyAdvertisement(adv = {}) {
  const reasons = [];
  const serviceUuids = adv.serviceUuids || [];
  const rssi = typeof adv.rssi === 'number' ? adv.rssi : -70;
  const name = typeof adv.name === 'string' ? adv.name.trim() : '';

  const appleBytes = getManufacturerBytes(adv.manufacturerData, COMPANY_IDS.APPLE);
  if (appleBytes.length > 0) {
    const continuityType = appleBytes[0];
    if (continuityType === 0x12) {
      reasons.push('Apple Find My / AirTag Continuity payload (0x004C, type 0x12)');
      return {
        threatId: 'STALKER-TRACKERS',
        classification: 'tracker-airtag',
        severity: rssi > -65 ? 'high' : 'medium',
        confidence: 0.94,
        reasons,
        recommendedAction: 'Check for unknown Find My / AirTag tracker moving with you.',
      };
    }
    if ([0x07, 0x09, 0x0f, 0x10].includes(continuityType)) {
      reasons.push(`Apple Continuity popup frame (0x004C, type 0x${continuityType.toString(16).padStart(2, '0')})`);
      return {
        threatId: 'BLE-SPAM-APPLE',
        classification: 'ble-spam-apple',
        severity: 'medium',
        confidence: 0.88,
        reasons,
        recommendedAction: 'Monitor burst rate; high frequency indicates Sour Apple / Flipper Zero spam.',
      };
    }
  }

  const msBytes = getManufacturerBytes(adv.manufacturerData, COMPANY_IDS.MICROSOFT);
  if (msBytes.length > 0 && msBytes[0] === 0x03) {
    reasons.push('Microsoft Swift Pair beacon (0x0006, subtype 0x03)');
    return {
      threatId: 'BLE-SPAM-SWIFT-FAST',
      classification: 'ble-spam-swift-pair',
      severity: 'medium',
      confidence: 0.9,
      reasons,
      recommendedAction: 'Verify legitimate Windows peripheral or disable Swift Pair notifications.',
    };
  }

  if (hasServiceUuid(serviceUuids, 'fe2c')) {
    reasons.push('Google Fast Pair service UUID (0xFE2C)');
    return {
      threatId: 'BLE-SPAM-SWIFT-FAST',
      classification: 'ble-spam-fast-pair',
      severity: 'medium',
      confidence: 0.86,
      reasons,
      recommendedAction: 'Watch for rapid MAC rotation indicating Fast Pair popup flooding.',
    };
  }

  if (hasServiceUuid(serviceUuids, 'feed')) {
    reasons.push('Tile tracker service UUID (0xFEED)');
    return {
      threatId: 'STALKER-TRACKERS',
      classification: 'tracker-tile',
      severity: rssi > -65 ? 'high' : 'medium',
      confidence: 0.92,
      reasons,
      recommendedAction: 'Verify whether this Tile tracker belongs to you.',
    };
  }

  if (hasServiceUuid(serviceUuids, 'fd5a')) {
    reasons.push('Samsung SmartTag service UUID (0xFD5A)');
    return {
      threatId: 'STALKER-TRACKERS',
      classification: 'tracker-smarttag',
      severity: rssi > -65 ? 'high' : 'medium',
      confidence: 0.92,
      reasons,
      recommendedAction: 'Verify whether this Samsung SmartTag belongs to you.',
    };
  }

  if (hasServiceUuid(serviceUuids, '1812')) {
    reasons.push('Advertises HID-over-GATT service (0x1812)');
    return {
      threatId: 'BADBT-SPOOF',
      classification: 'suspicious-hid-advert',
      severity: rssi > -35 ? 'high' : 'medium',
      confidence: 0.78,
      reasons,
      recommendedAction: 'Do not pair with unknown HID-over-GATT peripherals.',
    };
  }

  if (rssi > -25 && !name) {
    reasons.push(`Abnormally close unnamed transmitter (RSSI ${rssi} dBm)`);
    return {
      threatId: 'BLE-CONN-FLOOD',
      classification: 'proximity-anomaly',
      severity: 'low',
      confidence: 0.62,
      reasons,
      recommendedAction: 'Inspect nearby RF source if unexpected.',
    };
  }

  return {
    threatId: null,
    classification: 'benign',
    severity: 'info',
    confidence: 0.95,
    reasons: ['No known BLE spam, tracker, or spoofing indicators matched'],
    recommendedAction: 'No action required.',
  };
}

export function detectAdvertisingFlood(
  events = [],
  { windowMs = 5000, burstThreshold = 15, uniqueMacThreshold = 8 } = {},
) {
  if (!Array.isArray(events) || events.length === 0) {
    return {
      detected: false,
      severity: 'info',
      ratePerSec: 0,
      uniqueSenders: 0,
      totalEvents: 0,
      threatId: null,
      summary: 'No advertising events recorded.',
    };
  }

  const sorted = [...events].sort((a, b) => (a.timestamp || 0) - (b.timestamp || 0));
  let maxWindowCount = 0;
  let maxUniqueSenders = 0;
  let left = 0;
  const senderCounts = new Map();

  for (let right = 0; right < sorted.length; right += 1) {
    const rightKey = sorted[right].id || sorted[right].address || `anon-${right}`;
    senderCounts.set(rightKey, (senderCounts.get(rightKey) || 0) + 1);

    const rightTs = sorted[right].timestamp || 0;
    while (rightTs - (sorted[left].timestamp || 0) > windowMs) {
      const leftKey = sorted[left].id || sorted[left].address || `anon-${left}`;
      const nextCount = (senderCounts.get(leftKey) || 1) - 1;
      if (nextCount <= 0) senderCounts.delete(leftKey);
      else senderCounts.set(leftKey, nextCount);
      left += 1;
    }

    const windowCount = right - left + 1;
    if (windowCount > maxWindowCount) maxWindowCount = windowCount;
    if (senderCounts.size > maxUniqueSenders) maxUniqueSenders = senderCounts.size;
  }

  const ratePerSec = Number((maxWindowCount / (windowMs / 1000)).toFixed(2));
  const detected = maxWindowCount >= burstThreshold || maxUniqueSenders >= uniqueMacThreshold;

  return {
    detected,
    severity: detected ? (maxUniqueSenders >= uniqueMacThreshold ? 'high' : 'medium') : 'info',
    ratePerSec,
    uniqueSenders: maxUniqueSenders,
    totalEvents: events.length,
    threatId: detected ? 'BLE-CONN-FLOOD' : null,
    summary: detected
      ? `BLE advertising flood detected: ${maxWindowCount} frames (${maxUniqueSenders} unique senders) within ${windowMs}ms.`
      : `Normal ambient BLE traffic (${maxWindowCount} frames in ${windowMs}ms window).`,
  };
}

export function auditGattProfile(profile = {}) {
  const findings = [];
  let riskScore = 0;
  const services = Array.isArray(profile.services) ? profile.services : [];

  for (const svc of services) {
    const svcUuid = normalizeUuid(svc.uuid);
    if (svcUuid === '1812' || svcUuid.startsWith('00001812-')) {
      riskScore += 30;
      findings.push({
        threatId: 'BADBT-SPOOF',
        severity: 'high',
        serviceUuid: svc.uuid,
        detail: 'Exposes HID-over-GATT (0x1812) service capable of injecting keyboard/mouse input.',
      });
    }
    if (svcUuid === 'fe59' || svcUuid.startsWith('8ec90001')) {
      riskScore += 25;
      findings.push({
        threatId: 'SWEYNTOOTH',
        severity: 'medium',
        serviceUuid: svc.uuid,
        detail: 'Exposes Nordic DFU / OTA firmware update service.',
      });
    }

    const chars = Array.isArray(svc.characteristics) ? svc.characteristics : [];
    for (const ch of chars) {
      const props = ch.properties || {};
      const writable = Boolean(props.write || props.writeWithoutResponse);
      if (writable && !ch.authenticated) {
        riskScore += 25;
        findings.push({
          threatId: 'LEGACY-MITM',
          severity: 'high',
          serviceUuid: svc.uuid,
          characteristicUuid: ch.uuid,
          detail: `Unauthenticated writable characteristic (${ch.uuid}) allows arbitrary state/command writes.`,
        });
      }
    }
  }

  const clamped = Math.min(100, riskScore);
  const riskLevel = clamped >= 60 ? 'critical' : clamped >= 30 ? 'high' : clamped > 0 ? 'medium' : 'low';

  return {
    deviceName: profile.deviceName || 'Unknown BLE Device',
    riskScore: clamped,
    riskLevel,
    findings,
  };
}

export function generateSimulatedAttack(attackType = 'sour-apple') {
  const now = Date.now();
  switch (attackType) {
    case 'sour-apple':
      return {
        kind: 'advertisement',
        event: {
          id: 'DE:AD:BE:EF:00:01',
          name: '',
          rssi: -42,
          txPower: 12,
          manufacturerData: { [COMPANY_IDS.APPLE]: [0x0f, 0x05, 0xc1, 0x02, 0x7a] },
          serviceUuids: [],
          timestamp: now,
        },
      };
    case 'swift-pair':
      return {
        kind: 'advertisement',
        event: {
          id: 'DE:AD:BE:EF:00:02',
          name: 'Surface Pen Spoof',
          rssi: -48,
          txPower: 4,
          manufacturerData: { [COMPANY_IDS.MICROSOFT]: [0x03, 0x00, 0x80, 0x46, 0x61] },
          serviceUuids: [],
          timestamp: now,
        },
      };
    case 'fast-pair':
      return {
        kind: 'advertisement',
        event: {
          id: 'DE:AD:BE:EF:00:03',
          name: 'Pixel Buds Spoof',
          rssi: -44,
          txPower: 0,
          manufacturerData: {},
          serviceUuids: ['0000fe2c-0000-1000-8000-00805f9b34fb'],
          timestamp: now,
        },
      };
    case 'airtag-stalker':
      return {
        kind: 'advertisement',
        event: {
          id: 'AA:BB:CC:DD:EE:12',
          name: '',
          rssi: -52,
          txPower: 0,
          manufacturerData: { [COMPANY_IDS.APPLE]: [0x12, 0x19, 0x10, 0x44, 0x99] },
          serviceUuids: [],
          timestamp: now,
        },
      };
    case 'gatt-unauth-hid':
      return {
        kind: 'gatt',
        profile: {
          deviceName: 'Rogue HID Peripheral',
          services: [
            {
              uuid: '00001812-0000-1000-8000-00805f9b34fb',
              characteristics: [
                {
                  uuid: '00002a4d-0000-1000-8000-00805f9b34fb',
                  properties: { read: true, write: true, writeWithoutResponse: true, notify: true },
                  authenticated: false,
                },
              ],
            },
          ],
        },
      };
    default:
      return {
        kind: 'advertisement',
        event: {
          id: '11:22:33:44:55:66',
          name: 'Trusted Sensor',
          rssi: -68,
          txPower: -4,
          manufacturerData: {},
          serviceUuids: ['0000180f-0000-1000-8000-00805f9b34fb'],
          timestamp: now,
        },
      };
  }
}
