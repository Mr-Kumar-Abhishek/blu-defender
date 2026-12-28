/**
 * Blu-Defender Threat Catalog
 * Pure zero-DOM ES module covering Bluetooth Classic (BR/EDR) and BLE attack classes.
 */

export const ATTACK_CATEGORIES = Object.freeze([
  'crypto-downgrade',
  'stack-rce',
  'hid-injection',
  'ble-spam-dos',
  'tracking-surveillance',
]);

export const THREAT_CATALOG = Object.freeze([
  {
    id: 'KNOB',
    name: 'KNOB (Key Negotiation of Bluetooth)',
    category: 'crypto-downgrade',
    cves: ['CVE-2019-9506'],
    severity: 'critical',
    cvss: 8.1,
    protocol: 'BR/EDR',
    summary: 'MITM forces BR/EDR link encryption entropy down to 1 byte (8 bits), enabling brute-force key recovery in real time.',
    indicators: [
      'HCI Read Encryption Key Size returns < 16 octets',
      'Repeated LMP_encryption_key_size_req negotiation during pairing',
    ],
    mitigations: [
      'Enforce MinEncryptionKeySize = 16 in BlueZ /etc/bluetooth/main.conf',
      'Update host & controller firmware to reject key sizes < 16 octets',
      'Inspect btsnoop_hci.log for Read Encryption Key Size < 16',
    ],
  },
  {
    id: 'BIAS',
    name: 'BIAS (Bluetooth Impersonation AttackS)',
    category: 'crypto-downgrade',
    cves: ['CVE-2020-10135'],
    severity: 'high',
    cvss: 7.5,
    protocol: 'BR/EDR',
    summary: 'Exploits lack of mutual authentication during master-slave role switch to impersonate a previously paired device without knowing the link key.',
    indicators: [
      'Unauthenticated role switch before link-key authentication',
      'Legacy authentication downgrade from Secure Connections',
    ],
    mitigations: [
      'Enable Secure Connections Only (SC-only) mode where supported',
      'Apply vendor Bluetooth baseband firmware patches',
    ],
  },
  {
    id: 'BLURTOOTH',
    name: 'BLURtooth (Cross-Transport Key Derivation)',
    category: 'crypto-downgrade',
    cves: ['CVE-2020-15802'],
    severity: 'high',
    cvss: 7.4,
    protocol: 'Dual-Mode',
    summary: 'Abuses Cross-Transport Key Derivation (CTKD) to overwrite a stronger BR/EDR or BLE link key using a weaker or unauthenticated transport pairing.',
    indicators: [
      'Unexpected CTKD key derivation from BLE Just Works to BR/EDR',
      'Silent link key replacement for an already-bonded peer',
    ],
    mitigations: [
      'Disable JustWorksRepairing = never in BlueZ',
      'Upgrade to Bluetooth Core 5.1+ compliant CTKD restrictions',
    ],
  },
  {
    id: 'BLUFFS',
    name: 'BLUFFS (Forward & Future Secrecy Downgrade)',
    category: 'crypto-downgrade',
    cves: ['CVE-2023-24023'],
    severity: 'high',
    cvss: 6.8,
    protocol: 'BR/EDR',
    summary: 'Manipulates session key diversification and low-entropy key negotiation to break forward and future secrecy across BR/EDR sessions.',
    indicators: [
      'Session key derivation with weak diversifier or < 16-byte key size',
      'Repeated session re-keying anomalies in LMP/HCI logs',
    ],
    mitigations: [
      'Enforce Secure Connections Only and minimum 16-octet key size',
      'Apply OS/controller patches addressing CVE-2023-24023',
    ],
  },
  {
    id: 'LEGACY-MITM',
    name: 'Just Works & Legacy PIN MITM',
    category: 'crypto-downgrade',
    cves: ['CWE-287'],
    severity: 'high',
    cvss: 7.1,
    protocol: 'Dual-Mode',
    summary: 'Passive eavesdropping or active MITM against Legacy Pairing (4-digit PIN) or SSP Just Works mode without numeric comparison.',
    indicators: [
      'Pairing completes with IoCapability NoInputNoOutput (Just Works)',
      'Unencrypted ACL connection followed by sensitive profile access',
    ],
    mitigations: [
      'Require Numeric Comparison or Passkey Entry over Just Works',
      'Re-pair peripherals using LE Secure Connections',
    ],
  },
  {
    id: 'BLUEBORNE',
    name: 'BlueBorne (L2CAP/SDP/BNEP RCE)',
    category: 'stack-rce',
    cves: ['CVE-2017-0781', 'CVE-2017-0785', 'CVE-2017-1000251'],
    severity: 'critical',
    cvss: 9.8,
    protocol: 'BR/EDR',
    summary: 'Pre-authentication memory corruption and heap overflow in Android, Linux BlueZ, and Windows Bluetooth stacks over L2CAP/SDP/BNEP.',
    indicators: [
      'Malformed L2CAP configuration responses or oversized SDP continuations',
      'Unexpected bluetoothd / system_server crashes when discoverable',
    ],
    mitigations: [
      'Disable discoverable mode when not actively pairing',
      'Keep OS kernel and BlueZ packages patched',
    ],
  },
  {
    id: 'BLEEDINGTOOTH',
    name: 'BleedingTooth (Linux BlueZ Zero-Click RCE)',
    category: 'stack-rce',
    cves: ['CVE-2020-12351', 'CVE-2020-12352', 'CVE-2020-24490'],
    severity: 'critical',
    cvss: 8.8,
    protocol: 'Dual-Mode',
    summary: 'Zero-click type confusion and heap overflow in Linux kernel L2CAP/A2MP and HCI extended advertising parsing.',
    indicators: [
      'Malformed A2MP channel packets or oversized extended advertising reports',
      'Kernel oops in net/bluetooth/l2cap_core.c or a2mp.c',
    ],
    mitigations: [
      'Update Linux kernel >= 5.9 / distro security patches',
      'Disable unused High Speed / A2MP and LE extended scanning if unneeded',
    ],
  },
  {
    id: 'BRAKTOOTH',
    name: 'BrakTooth (BR/EDR SoC Firmware Crashes & RCE)',
    category: 'stack-rce',
    cves: ['CVE-2021-28139', 'CVE-2021-34144'],
    severity: 'high',
    cvss: 7.5,
    protocol: 'BR/EDR',
    summary: 'Malformed LMP packets crash or deadlock Bluetooth Classic SoC firmware across millions of laptops, phones, and IoT devices.',
    indicators: [
      'Sudden HCI hardware error events or controller watchdog resets',
      'Burst of malformed LMP/HCI pairing frames',
    ],
    mitigations: [
      'Apply SoC vendor firmware updates (Intel, Qualcomm, ESP32, etc.)',
      'Keep Bluetooth radio off in untrusted public environments',
    ],
  },
  {
    id: 'SWEYNTOOTH',
    name: 'SweynTooth (BLE SoC Deadlock & Security Bypass)',
    category: 'stack-rce',
    cves: ['CVE-2019-16336', 'CVE-2019-17519'],
    severity: 'high',
    cvss: 7.5,
    protocol: 'BLE',
    summary: 'Malformed BLE LLID/LL_LENGTH/SMP frames trigger SoC crashes, deadlocks, or silent pairing bypass on BLE peripherals.',
    indicators: [
      'Peripheral stops advertising after malformed connection request',
      'Repeated SMP pairing aborts or zero-length L2CAP bursts',
    ],
    mitigations: [
      'Update peripheral BLE SDK/firmware',
      'Isolate unpatchable medical/IoT BLE devices from untrusted RF spaces',
    ],
  },
  {
    id: 'BLUEFRAG',
    name: 'BlueFrag (Android L2CAP Silent RCE)',
    category: 'stack-rce',
    cves: ['CVE-2020-0022'],
    severity: 'critical',
    cvss: 8.8,
    protocol: 'BR/EDR',
    summary: 'Out-of-bounds write in Android Bluetooth L2CAP packet reassembly allows silent zero-click RCE knowing only the target BD_ADDR.',
    indicators: [
      'Fragmented ACL/L2CAP frames with invalid length headers',
      'Android com.android.bluetooth daemon crash',
    ],
    mitigations: [
      'Apply Android Security Patch Level >= 2020-02-01',
      'Disable Bluetooth when unused to prevent BD_ADDR discovery',
    ],
  },
  {
    id: 'HID-INJECTION',
    name: 'Unauthenticated HID Keystroke Injection',
    category: 'hid-injection',
    cves: ['CVE-2023-45866'],
    severity: 'critical',
    cvss: 8.8,
    protocol: 'BR/EDR',
    summary: 'Attacker impersonates a Bluetooth keyboard and injects keystrokes over unauthenticated L2CAP HID Control (PSM 0x0011) / Interrupt (PSM 0x0013) channels.',
    indicators: [
      'L2CAP Connection Request to PSM 0x0011 or 0x0013 without prior HCI Encryption Change',
      'Unsolicited HID keyboard attachment or rapid scripted keystrokes',
    ],
    mitigations: [
      'Apply OS patches enforcing authentication on HID PSM 0x0011/0x0013',
      'Set ClassicBundledCmds / HID encryption enforcement in BlueZ',
      'Audit btsnoop_hci.log for unencrypted PSM 0x0011/0x0013 connections',
    ],
  },
  {
    id: 'BADBT-SPOOF',
    name: 'BadBT / GATT HID Profile Spoofing',
    category: 'hid-injection',
    cves: ['CWE-290'],
    severity: 'high',
    cvss: 7.3,
    protocol: 'Dual-Mode',
    summary: 'Rogue peripheral exposes HID-over-GATT (0x1812) or unauthenticated writable characteristics to inject input or hijack bonded sessions.',
    indicators: [
      'Unexpected GATT HID service (0x1812) on non-input peripheral',
      'Writable GATT characteristics without encryption/authentication',
    ],
    mitigations: [
      'Inspect GATT profiles with Blu-Defender before trusting peripherals',
      'Remove stale/unknown bonded HID devices from OS Bluetooth settings',
    ],
  },
  {
    id: 'BLE-SPAM-APPLE',
    name: 'Sour Apple / Flipper Zero Continuity Spam',
    category: 'ble-spam-dos',
    cves: ['CWE-400'],
    severity: 'medium',
    cvss: 5.3,
    protocol: 'BLE',
    summary: 'Floods nearby Apple devices with spoofed Continuity (0x004C) proximity action and AirPods/AppleTV pairing popups, causing UI DoS.',
    indicators: [
      'High-rate BLE advertisements with Company ID 0x004C and Continuity types 0x07/0x09/0x0F/0x10',
      'Rapid randomized MAC rotation within a 5-second window',
    ],
    mitigations: [
      'Enable Lockdown / disable automatic AirPods/Handoff popups where possible',
      'Use Blu-Defender BLE Sentinel to detect and log spam burst source RSSI',
    ],
  },
  {
    id: 'BLE-SPAM-SWIFT-FAST',
    name: 'Swift Pair & Fast Pair Popup Flood',
    category: 'ble-spam-dos',
    cves: ['CWE-400'],
    severity: 'medium',
    cvss: 5.3,
    protocol: 'BLE',
    summary: 'Spoofs Microsoft Swift Pair (0x0006), Google Fast Pair (0xFE2C), or Samsung Easy Setup (0x0075) advertisements to spam pairing notifications.',
    indicators: [
      'Burst of 0x0006 (Swift Pair 0x03) or 0xFE2C service UUID advertisements',
      'Multiple distinct randomized addresses emitting identical vendor payloads',
    ],
    mitigations: [
      'Disable "Show notifications to connect using Swift Pair" on Windows',
      'Disable "Scan for nearby devices" / Fast Pair popups on Android',
    ],
  },
  {
    id: 'BLE-CONN-FLOOD',
    name: 'BLE Advertising & Connection Flood (DoS)',
    category: 'ble-spam-dos',
    cves: ['CWE-770'],
    severity: 'medium',
    cvss: 6.1,
    protocol: 'BLE',
    summary: 'Saturates BLE advertising channels (37/38/39) or exhausts peripheral connection slots via rapid connect/disconnect loops.',
    indicators: [
      'Advertising event rate exceeding normal ambient baseline',
      'Rapid HCI LE Create Connection / Disconnect loops in btsnoop_hci.log',
    ],
    mitigations: [
      'Enable controller-level advertising allowlists/resolving lists',
      'Capture btsnoop_hci.log to identify flooding peer BD_ADDR',
    ],
  },
  {
    id: 'STALKER-TRACKERS',
    name: 'Unauthorized BLE Tracker Surveillance',
    category: 'tracking-surveillance',
    cves: ['CWE-200'],
    severity: 'high',
    cvss: 6.5,
    protocol: 'BLE',
    summary: 'Covert physical tracking via Find My / AirTag (0x004C:0x12), Tile (0xFEED), or Samsung SmartTag (0xFD5A) beacons traveling with a target.',
    indicators: [
      'Persistent Find My (0x004C type 0x12), Tile (0xFEED), or SmartTag (0xFD5A) beacon',
      'Strong RSSI (> -65 dBm) following user across locations',
    ],
    mitigations: [
      'Enable Unknown Tracker Alerts on Android/iOS',
      'Scan nearby BLE advertisements and physically locate/disable unknown tags',
    ],
  },
  {
    id: 'CLASSIC-RECON',
    name: 'Bluejacking, Bluesnarfing & Bluebugging',
    category: 'tracking-surveillance',
    cves: ['CWE-306'],
    severity: 'medium',
    cvss: 6.4,
    protocol: 'BR/EDR',
    summary: 'Classic OBEX/RFCOMM/AT-command abuse allowing unsolicited message pushes, phonebook exfiltration, or covert call/SMS control on legacy stacks.',
    indicators: [
      'Unexpected OBEX Push / RFCOMM channel probes in HCI logs',
      'Device left permanently discoverable with legacy PINs (0000/1234)',
    ],
    mitigations: [
      'Disable discoverable mode and unused OBEX/DUN/SPP profiles',
      'Remove legacy devices that cannot enforce SSP + Secure Connections',
    ],
  },
]);

export function getAttackCategories() {
  return [...ATTACK_CATEGORIES];
}

export function getThreatById(id) {
  if (!id) return null;
  const target = String(id).trim().toUpperCase();
  return THREAT_CATALOG.find((item) => item.id.toUpperCase() === target) || null;
}

export function searchThreats(query = '', { category = 'all', severity = 'all' } = {}) {
  const q = String(query || '').trim().toLowerCase();
  return THREAT_CATALOG.filter((entry) => {
    if (category !== 'all' && entry.category !== category) return false;
    if (severity !== 'all' && entry.severity !== severity) return false;
    if (!q) return true;
    const haystack = [
      entry.id,
      entry.name,
      entry.category,
      entry.protocol,
      entry.summary,
      ...entry.cves,
      ...entry.indicators,
      ...entry.mitigations,
    ]
      .join(' ')
      .toLowerCase();
    return haystack.includes(q);
  });
}
