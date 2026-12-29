/**
 * Blu-Defender Security Posture Scorer, OS Hardening Profiles & Report Exporter
 * Pure zero-DOM ES module.
 */

export const HARDENING_PROFILES = Object.freeze({
  linux: {
    platform: 'linux',
    title: 'Linux (BlueZ 5.x)',
    summary: 'Harden BlueZ daemon against KNOB, BLURtooth, HID injection, and passive reconnaissance.',
    checklist: [
      { id: 'linux-min-key', label: 'Enforce MinEncryptionKeySize = 16 in /etc/bluetooth/main.conf', weight: 30, impact: 'Blocks KNOB (CVE-2019-9506)' },
      { id: 'linux-justworks', label: 'Set JustWorksRepairing = never in /etc/bluetooth/main.conf', weight: 25, impact: 'Blocks BLURtooth & silent re-pairing' },
      { id: 'linux-sc-only', label: 'Enable Secure Connections Only (btmgmt sc only)', weight: 25, impact: 'Blocks Legacy PIN & BIAS downgrades' },
      { id: 'linux-discoverable', label: 'Disable Discoverable & Pairable modes when idle', weight: 20, impact: 'Reduces BlueBorne & BlueFrag exposure' },
    ],
    scriptOrConfig: `# /etc/bluetooth/main.conf
[General]
JustWorksRepairing = never
MinEncryptionKeySize = 16
Privacy = device
DiscoverableTimeout = 30
PairableTimeout = 60

# Hardening commands (run as root)
sudo btmgmt sc only
sudo btmgmt bondable off
sudo btmgmt discov off
sudo systemctl restart bluetooth`,
  },
  android: {
    platform: 'android',
    title: 'Android (12–15+)',
    summary: 'Harden Android against BlueFrag, CVE-2023-45866 HID injection, Fast Pair spam, and stalker trackers.',
    checklist: [
      { id: 'android-patch', label: 'Verify Android Security Patch Level is current', weight: 30, impact: 'Patches BlueFrag & CVE-2023-45866' },
      { id: 'android-tracker', label: 'Enable Unknown Tracker Alerts (Settings > Safety & emergency)', weight: 25, impact: 'Alerts on AirTag/Find My tracking' },
      { id: 'android-nearby', label: 'Disable Nearby Share / Fast Pair "Scan for nearby devices"', weight: 25, impact: 'Mitigates BLE Fast Pair spam' },
      { id: 'android-btsnoop', label: 'Capture & audit btsnoop_hci.log via Developer Options if attacked', weight: 20, impact: 'Enables forensic attack verification' },
    ],
    scriptOrConfig: `# Android ADB Hardening & Forensics Commands
adb shell settings put global ble_scan_always_enabled 0
adb shell settings put secure bluetooth_on 0   # Turn off when unused
# Pull HCI capture after enabling "Enable Bluetooth HCI snoop log":
adb bugreport ./android-bugreport.zip`,
  },
  ios: {
    platform: 'ios',
    title: 'iOS / iPadOS',
    summary: 'Mitigate Sour Apple / Flipper Zero Continuity popups and unauthorized BLE tracking.',
    checklist: [
      { id: 'ios-update', label: 'Keep iOS updated to latest security release', weight: 35, impact: 'Patches kernel & Bluetooth baseband CVEs' },
      { id: 'ios-tracker', label: 'Enable Tracking Notifications & Find My alerts', weight: 25, impact: 'Detects unauthorized AirTags' },
      { id: 'ios-control', label: 'Disable Bluetooth in Settings (not just Control Center) in hostile RF areas', weight: 25, impact: 'Stops Sour Apple popup DoS' },
      { id: 'ios-lockdown', label: 'Use Lockdown Mode in high-risk environments', weight: 15, impact: 'Restricts untrusted accessory connections' },
    ],
    scriptOrConfig: `# iOS Hardening Guidance
1. Settings > Bluetooth -> Toggle OFF (Control Center only disconnects).
2. Settings > Privacy & Security > Location Services > System Services -> Keep Find My active for tracker alerts.
3. Settings > General > AirDrop -> Receiving Off (or Contacts Only).`,
  },
  macos: {
    platform: 'macos',
    title: 'macOS (Sonoma / Sequoia)',
    summary: 'Protect macOS against unauthenticated HID injection and Continuity spoofing.',
    checklist: [
      { id: 'macos-update', label: 'Apply macOS security updates (CVE-2023-45866 patched)', weight: 35, impact: 'Blocks unauthenticated HID keystroke injection' },
      { id: 'macos-sharing', label: 'Disable Bluetooth Sharing in System Settings > General > Sharing', weight: 25, impact: 'Prevents OBEX file push/recon' },
      { id: 'macos-airdrop', label: 'Set AirDrop to Receiving Off or Contacts Only', weight: 20, impact: 'Reduces BLE Continuity attack surface' },
      { id: 'macos-audit', label: 'Remove unused paired HID keyboards/mice', weight: 20, impact: 'Prevents stale link-key impersonation' },
    ],
    scriptOrConfig: `# macOS Terminal Audit
system_profiler SPBluetoothDataType
defaults read /Library/Preferences/com.apple.Bluetooth.plist`,
  },
  windows: {
    platform: 'windows',
    title: 'Windows 11 / 10',
    summary: 'Disable Swift Pair spam and enforce secure Bluetooth driver hygiene.',
    checklist: [
      { id: 'win-swift', label: 'Disable "Show notifications to connect using Swift Pair"', weight: 30, impact: 'Blocks Swift Pair BLE spam popups' },
      { id: 'win-driver', label: 'Update Intel/Qualcomm/Realtek Bluetooth drivers via Windows Update', weight: 30, impact: 'Patches BrakTooth & BlueBorne' },
      { id: 'win-discov', label: 'Disable "Allow Bluetooth devices to find this PC"', weight: 20, impact: 'Prevents passive BD_ADDR discovery' },
      { id: 'win-unused', label: 'Remove stale paired devices in Bluetooth & devices', weight: 20, impact: 'Reduces BIAS/HID spoofing risk' },
    ],
    scriptOrConfig: `# Windows PowerShell Audit
Get-PnpDevice -Class Bluetooth | Select-Object Status, FriendlyName, InstanceId
# Disable Swift Pair notifications via Settings > Bluetooth & devices > Devices`,
  },
});

export function getHardeningProfile(platform = 'linux') {
  const key = String(platform || 'linux').toLowerCase();
  return HARDENING_PROFILES[key] || HARDENING_PROFILES.linux;
}

export function calculatePostureScore(findings = [], completedChecklistIds = [], platform = 'linux') {
  const profile = getHardeningProfile(platform);
  const completedSet = new Set(completedChecklistIds || []);

  const totalWeight = profile.checklist.reduce((sum, item) => sum + item.weight, 0) || 100;
  const completedWeight = profile.checklist.reduce(
    (sum, item) => (completedSet.has(item.id) ? sum + item.weight : sum),
    0,
  );
  const checklistCoveragePct = Math.round((completedWeight / totalWeight) * 100);

  let penalty = 0;
  for (const f of findings || []) {
    if (f.severity === 'critical') penalty += 25;
    else if (f.severity === 'high') penalty += 15;
    else if (f.severity === 'medium') penalty += 8;
    else if (f.severity === 'low') penalty += 3;
  }

  // Base 40 points + up to 60 points from checklist, minus active finding penalties
  const rawScore = 40 + Math.round((checklistCoveragePct / 100) * 60) - penalty;
  const score = Math.max(0, Math.min(100, rawScore));

  let grade = 'F';
  if (score >= 90) grade = 'A';
  else if (score >= 75) grade = 'B';
  else if (score >= 60) grade = 'C';
  else if (score >= 40) grade = 'D';

  return {
    score,
    grade,
    activeThreatsCount: (findings || []).length,
    checklistCoveragePct,
  };
}

export function exportIncidentReport(state = {}, format = 'markdown') {
  const generatedAt = state.generatedAt || new Date().toISOString();
  const platform = state.platform || 'linux';
  const findings = Array.isArray(state.findings) ? state.findings : [];
  const posture = calculatePostureScore(findings, state.completedChecklistIds || [], platform);

  const payload = {
    tool: 'Blu-Defender PWA',
    generatedAt,
    platform,
    posture,
    findings,
  };

  if (format === 'json') {
    return JSON.stringify(payload, null, 2);
  }

  const lines = [
    '# Blu-Defender Incident & Posture Report',
    '',
    `- **Generated At:** ${generatedAt}`,
    `- **Target Platform:** ${platform}`,
    `- **Security Posture Score:** ${posture.score}/100 (Grade **${posture.grade}**)`,
    `- **Hardening Checklist Coverage:** ${posture.checklistCoveragePct}%`,
    `- **Active Findings:** ${findings.length}`,
    '',
    '## Detected Findings',
    '',
  ];

  const sanitizeCell = (val) => String(val ?? '').replace(/[\r\n]+/g, ' ').replace(/\|/g, '\\|');

  if (findings.length === 0) {
    lines.push('No active Bluetooth security anomalies were recorded.');
  } else {
    lines.push('| Severity | Threat ID | Detail |');
    lines.push('| --- | --- | --- |');
    for (const f of findings) {
      lines.push(`| ${sanitizeCell(f.severity || 'info')} | ${sanitizeCell(f.threatId || 'N/A')} | ${sanitizeCell(f.detail || '')} |`);
    }
  }

  return lines.join('\n');
}
