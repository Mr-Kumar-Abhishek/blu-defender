/**
 * Blu-Defender Offline HCI Forensics Engine (RFC 1761 / Android btsnoop_hci.log)
 * Pure zero-DOM ES module for parsing binary btsnoop captures and detecting Classic/BLE attacks.
 */

const BTSNOOP_MAGIC = 'btsnoop\0';
const BTSNOOP_HEADER_LEN = 16;
const RECORD_HEADER_LEN = 24;
export const MAX_BTSNOOP_BYTES = 32 * 1024 * 1024;
export const MAX_BTSNOOP_RECORDS = 200_000;

export function parseBtsnoop(
  input,
  { maxBytes = MAX_BTSNOOP_BYTES, maxRecords = MAX_BTSNOOP_RECORDS } = {},
) {
  const bytes = input instanceof Uint8Array ? input : new Uint8Array(input || 0);
  if (bytes.byteLength > maxBytes) {
    throw new Error(`btsnoop file exceeds maximum allowed size (${maxBytes} bytes).`);
  }
  if (bytes.byteLength < BTSNOOP_HEADER_LEN) {
    throw new Error(`Invalid btsnoop file: expected at least ${BTSNOOP_HEADER_LEN} bytes.`);
  }

  let magic = '';
  for (let i = 0; i < 8; i += 1) {
    magic += String.fromCharCode(bytes[i]);
  }
  if (magic !== BTSNOOP_MAGIC) {
    throw new Error('Invalid btsnoop magic header: expected "btsnoop\\0".');
  }

  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const version = view.getUint32(8, false);
  const datalink = view.getUint32(12, false);
  if (version !== 1) {
    throw new Error(`Unsupported btsnoop version: ${version}.`);
  }

  const records = [];
  let offset = BTSNOOP_HEADER_LEN;
  while (offset + RECORD_HEADER_LEN <= bytes.byteLength) {
    if (records.length >= maxRecords) {
      throw new Error(`btsnoop file exceeds maximum record limit (${maxRecords}).`);
    }
    const origLen = view.getUint32(offset, false);
    const inclLen = view.getUint32(offset + 4, false);
    const flags = view.getUint32(offset + 8, false);
    const drops = view.getUint32(offset + 12, false);
    const timestampUs = view.getBigUint64(offset + 16, false);
    offset += RECORD_HEADER_LEN;

    if (offset + inclLen > bytes.byteLength) {
      throw new Error(`Truncated btsnoop record at offset ${offset}.`);
    }

    const payload = bytes.subarray(offset, offset + inclLen);
    offset += inclLen;

    const hciType = datalink === 1002 && payload.length > 0 ? payload[0] : null;
    const hciBody = datalink === 1002 && payload.length > 0 ? payload.subarray(1) : payload;

    records.push({
      index: records.length,
      origLen,
      inclLen,
      flags,
      drops,
      timestampUs,
      hciType,
      payload: hciBody,
    });
  }

  return { version, datalink, records };
}

export function analyzeHciRecords(records = []) {
  const findings = [];
  const encryptedHandles = new Set();
  const connectedHandles = new Set();
  const timestampsMs = [];

  for (const rec of records) {
    const tsMs = Number(rec.timestampUs / 1000n);
    timestampsMs.push(tsMs);
    const body = rec.payload || new Uint8Array(0);

    // HCI Event Packet (0x04)
    if (rec.hciType === 0x04 && body.length >= 2) {
      const eventCode = body[0];

      // Connection Complete (0x03): status(1), handle(2 LE)
      if (eventCode === 0x03 && body.length >= 5 && body[2] === 0x00) {
        const handle = body[3] | ((body[4] & 0x0f) << 8);
        connectedHandles.add(handle);
      }

      // Encryption Change (0x08): status(1), handle(2 LE), enabled(1)
      if (eventCode === 0x08 && body.length >= 6) {
        const status = body[2];
        const handle = body[3] | ((body[4] & 0x0f) << 8);
        const enabled = body[5];
        if (status === 0x00 && enabled >= 0x01) {
          encryptedHandles.add(handle);
        }
      }

      // Command Complete (0x0E) for Read Encryption Key Size (0x1408 -> LE 0x08 0x14)
      if (eventCode === 0x0e && body.length >= 9) {
        const opcode = body[3] | (body[4] << 8);
        const status = body[5];
        if (opcode === 0x1408 && status === 0x00) {
          const handle = body[6] | ((body[7] & 0x0f) << 8);
          const keySize = body[8];
          if (keySize < 16) {
            findings.push({
              threatId: 'KNOB',
              cve: 'CVE-2019-9506',
              severity: 'critical',
              recordIndex: rec.index,
              detail: `KNOB key-size downgrade detected on handle 0x${handle.toString(16)}: encryption key size is ${keySize} octets (< 16).`,
            });
          }
        }
      }
    }

    // HCI ACL Data Packet (0x02): handle+flags(2), aclLen(2), l2capLen(2), cid(2)
    if (rec.hciType === 0x02 && body.length >= 12) {
      const handle = body[0] | ((body[1] & 0x0f) << 8);
      const cid = body[6] | (body[7] << 8);

      // L2CAP Signaling Channel (0x0001): code(1), id(1), len(2), psm(2 LE)
      if (cid === 0x0001 && body[8] === 0x02 && body.length >= 14) {
        const psm = body[12] | (body[13] << 8);
        if ((psm === 0x0011 || psm === 0x0013) && !encryptedHandles.has(handle)) {
          findings.push({
            threatId: 'HID-INJECTION',
            cve: 'CVE-2023-45866',
            severity: 'critical',
            recordIndex: rec.index,
            detail: `Unauthenticated HID L2CAP Connection Request (PSM 0x${psm.toString(16).padStart(4, '0')}) on unencrypted handle 0x${handle.toString(16)}.`,
          });
        }
      }
    }
  }

  // Unencrypted active connection check
  for (const handle of connectedHandles) {
    if (!encryptedHandles.has(handle)) {
      findings.push({
        threatId: 'LEGACY-MITM',
        cve: 'CWE-287',
        severity: 'high',
        recordIndex: null,
        detail: `Connection handle 0x${handle.toString(16)} completed without HCI Encryption Change.`,
      });
    }
  }

  // HCI / Pairing Flood check (>= 20 packets within 1000ms)
  timestampsMs.sort((a, b) => a - b);
  let left = 0;
  let maxBurst = 0;
  for (let right = 0; right < timestampsMs.length; right += 1) {
    while (timestampsMs[right] - timestampsMs[left] > 1000) {
      left += 1;
    }
    if (right - left + 1 > maxBurst) maxBurst = right - left + 1;
  }
  if (maxBurst >= 20) {
    findings.push({
      threatId: 'BRAKTOOTH',
      cve: 'CVE-2021-28139',
      severity: 'high',
      recordIndex: null,
      detail: `HCI packet flood detected: ${maxBurst} frames within 1000ms window (possible BrakTooth/SweynTooth DoS).`,
    });
  }

  return {
    totalRecords: records.length,
    findings,
    summary:
      findings.length === 0
        ? `Analyzed ${records.length} HCI records: no KNOB, unauthenticated HID, or flood anomalies detected.`
        : `Analyzed ${records.length} HCI records: ${findings.length} security finding(s) detected.`,
  };
}

function encodeBtsnoop(packets) {
  const totalBytes =
    BTSNOOP_HEADER_LEN +
    packets.reduce((acc, pkt) => acc + RECORD_HEADER_LEN + pkt.data.length, 0);
  const buf = new Uint8Array(totalBytes);
  const view = new DataView(buf.buffer);

  for (let i = 0; i < 8; i += 1) buf[i] = BTSNOOP_MAGIC.charCodeAt(i);
  view.setUint32(8, 1, false);
  view.setUint32(12, 1002, false); // HCI H4

  let offset = BTSNOOP_HEADER_LEN;
  for (const pkt of packets) {
    view.setUint32(offset, pkt.data.length, false);
    view.setUint32(offset + 4, pkt.data.length, false);
    view.setUint32(offset + 8, pkt.flags ?? 0, false);
    view.setUint32(offset + 12, 0, false);
    view.setBigUint64(offset + 16, BigInt(pkt.timestampUs ?? 1_000_000), false);
    offset += RECORD_HEADER_LEN;
    buf.set(pkt.data, offset);
    offset += pkt.data.length;
  }
  return buf;
}

export function buildSyntheticBtsnoop(scenario = 'clean') {
  const baseTs = 1_700_000_000_000n;

  if (scenario === 'knob') {
    return encodeBtsnoop([
      // Connection Complete handle 0x000b
      { timestampUs: baseTs, data: Uint8Array.from([0x04, 0x03, 0x0b, 0x00, 0x0b, 0x00, 1, 2, 3, 4, 5, 6, 0x01, 0x00]) },
      // Encryption Change enabled
      { timestampUs: baseTs + 1000n, data: Uint8Array.from([0x04, 0x08, 0x04, 0x00, 0x0b, 0x00, 0x01]) },
      // Command Complete: Read Encryption Key Size (0x1408) -> keySize = 1 (KNOB!)
      { timestampUs: baseTs + 2000n, data: Uint8Array.from([0x04, 0x0e, 0x07, 0x01, 0x08, 0x14, 0x00, 0x0b, 0x00, 0x01]) },
    ]);
  }

  if (scenario === 'hid-injection') {
    return encodeBtsnoop([
      // ACL L2CAP Connection Request to PSM 0x0011 (HID Control) on unencrypted handle 0x000c
      {
        timestampUs: baseTs,
        data: Uint8Array.from([
          0x02, // ACL
          0x0c, 0x20, // handle 0x000c
          0x08, 0x00, // ACL len 8
          0x04, 0x00, // L2CAP len 4
          0x01, 0x00, // CID 0x0001 (Signaling)
          0x02, 0x01, 0x04, 0x00, // L2CAP_CONN_REQ
          0x11, 0x00, // PSM 0x0011 (HID Control)
          0x40, 0x00, // SCID
        ]),
      },
    ]);
  }

  if (scenario === 'hci-flood') {
    const packets = [];
    for (let i = 0; i < 24; i += 1) {
      packets.push({
        timestampUs: baseTs + BigInt(i * 10_000), // 24 packets in 240ms
        data: Uint8Array.from([0x04, 0x0f, 0x04, 0x00, 0x01, 0x01, 0x04]),
      });
    }
    return encodeBtsnoop(packets);
  }

  // 'clean'
  return encodeBtsnoop([
    { timestampUs: baseTs, data: Uint8Array.from([0x04, 0x03, 0x0b, 0x00, 0x0b, 0x00, 1, 2, 3, 4, 5, 6, 0x01, 0x00]) },
    { timestampUs: baseTs + 1000n, data: Uint8Array.from([0x04, 0x08, 0x04, 0x00, 0x0b, 0x00, 0x01]) },
    { timestampUs: baseTs + 2000n, data: Uint8Array.from([0x04, 0x0e, 0x07, 0x01, 0x08, 0x14, 0x00, 0x0b, 0x00, 0x10]) },
  ]);
}
