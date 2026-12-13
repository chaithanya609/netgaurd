import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';

const RUNTIME_KEY = crypto.randomBytes(32);

export function getServerSecret(): Buffer {
  const envSecret = process.env.SESSION_SECRET || process.env.CREDENTIAL_ENCRYPTION_KEY;
  if (envSecret && envSecret.trim().length > 0) {
    return crypto.createHash('sha256').update(envSecret).digest();
  }
  return RUNTIME_KEY;
}

export function sha256(content: string): string {
  return crypto.createHash('sha256').update(content, 'utf8').digest('hex');
}

export function hashPassword(password: string): string {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(password, salt, 64).toString('hex');
  return `${salt}:${derived}`;
}

export function verifyPassword(password: string, storedHash: string): boolean {
  const parts = storedHash.split(':');
  if (parts.length !== 2) return false;
  const [salt, keyHex] = parts;
  if (!salt || !keyHex) return false;
  const keyBuf = Buffer.from(keyHex, 'hex');
  const derived = crypto.scryptSync(password, salt, 64);
  if (keyBuf.length !== derived.length) return false;
  return crypto.timingSafeEqual(keyBuf, derived);
}

export function encryptSecret(plaintext: string): string {
  const key = getServerSecret();
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const encrypted = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return `${iv.toString('hex')}:${tag.toString('hex')}:${encrypted.toString('hex')}`;
}

export interface SessionPayload {
  userId: number;
  username: string;
  role: 'admin' | 'operator' | 'auditor';
  fullName: string;
  csrfToken: string;
  exp: number;
}

export function signSessionToken(payload: Omit<SessionPayload, 'exp' | 'csrfToken'>): {
  token: string;
  csrfToken: string;
  exp: number;
} {
  const csrfToken = crypto.randomBytes(24).toString('hex');
  const exp = Date.now() + 8 * 60 * 60 * 1000;
  const fullPayload: SessionPayload = {
    ...payload,
    csrfToken,
    exp,
  };
  const data = Buffer.from(JSON.stringify(fullPayload), 'utf8').toString('base64url');
  const sig = crypto.createHmac('sha256', getServerSecret()).update(data).digest('base64url');
  return {
    token: `${data}.${sig}`,
    csrfToken,
    exp,
  };
}

export function verifySessionToken(token: string): SessionPayload | null {
  try {
    const parts = token.split('.');
    if (parts.length !== 2) return null;
    const [data, sig] = parts;
    if (!data || !sig) return null;
    const expectedSig = crypto.createHmac('sha256', getServerSecret()).update(data).digest('base64url');
    const a = Buffer.from(sig, 'utf8');
    const b = Buffer.from(expectedSig, 'utf8');
    if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
    const decoded = JSON.parse(Buffer.from(data, 'base64url').toString('utf8')) as SessionPayload;
    if (!decoded || typeof decoded.exp !== 'number' || decoded.exp < Date.now()) {
      return null;
    }
    return decoded;
  } catch {
    return null;
  }
}

export interface DiffLine {
  lineNumberOld: number | null;
  lineNumberNew: number | null;
  type: 'unchanged' | 'removed' | 'added';
  content: string;
}

export function computeConfigDiff(oldText: string, newText: string): {
  lines: DiffLine[];
  addedCount: number;
  removedCount: number;
  summary: string;
} {
  const oldLines = oldText.replace(/\r\n/g, '\n').split('\n');
  const newLines = newText.replace(/\r\n/g, '\n').split('\n');
  const m = oldLines.length;
  const n = newLines.length;

  const dp: number[][] = Array.from({ length: m + 1 }, () => Array(n + 1).fill(0));
  for (let i = m - 1; i >= 0; i--) {
    for (let j = n - 1; j >= 0; j--) {
      if (oldLines[i] === newLines[j]) {
        dp[i][j] = 1 + dp[i + 1][j + 1];
      } else {
        dp[i][j] = Math.max(dp[i + 1][j], dp[i][j + 1]);
      }
    }
  }

  const lines: DiffLine[] = [];
  let i = 0;
  let j = 0;
  let oldNum = 1;
  let newNum = 1;
  let addedCount = 0;
  let removedCount = 0;

  while (i < m && j < n) {
    if (oldLines[i] === newLines[j]) {
      lines.push({ lineNumberOld: oldNum++, lineNumberNew: newNum++, type: 'unchanged', content: oldLines[i] });
      i++;
      j++;
    } else if (dp[i + 1][j] >= dp[i][j + 1]) {
      lines.push({ lineNumberOld: oldNum++, lineNumberNew: null, type: 'removed', content: oldLines[i] });
      removedCount++;
      i++;
    } else {
      lines.push({ lineNumberOld: null, lineNumberNew: newNum++, type: 'added', content: newLines[j] });
      addedCount++;
      j++;
    }
  }

  while (i < m) {
    lines.push({ lineNumberOld: oldNum++, lineNumberNew: null, type: 'removed', content: oldLines[i] });
    removedCount++;
    i++;
  }
  while (j < n) {
    lines.push({ lineNumberOld: null, lineNumberNew: newNum++, type: 'added', content: newLines[j] });
    addedCount++;
    j++;
  }

  const summary = `+${addedCount} lines added, -${removedCount} lines removed`;
  return { lines, addedCount, removedCount, summary };
}

export interface FirewallRuleRow {
  id: number;
  device_id: number;
  rule_order: number;
  rule_name: string;
  action: string;
  direction: string;
  protocol: string;
  source_cidr: string;
  destination_cidr: string;
  destination_port: string;
  description: string;
  enabled: number;
}

export interface FirewallFinding {
  ruleId: number | null;
  ruleName: string;
  category: string;
  severity: 'Critical' | 'High' | 'Medium' | 'Low';
  issue: string;
  recommendation: string;
}

const RISKY_PORTS = new Set(['21', '23', '135', '139', '445', '161', '3389', '4444', '31337', '5900']);
const MGMT_PORTS = new Set(['22', '80', '443', '8080', '8443', '161', '23']);

export function auditFirewallRules(rules: FirewallRuleRow[]): {
  findings: FirewallFinding[];
  ruleStatusMap: Map<number, { status: string; notes: string[] }>;
  complianceScore: number;
} {
  const findings: FirewallFinding[] = [];
  const ruleStatusMap = new Map<number, { status: string; notes: string[] }>();
  const activeRules = [...rules].filter((r) => r.enabled === 1).sort((a, b) => a.rule_order - b.rule_order);
  const seenSignatures = new Map<string, string>();

  for (const rule of rules) {
    ruleStatusMap.set(rule.id, { status: 'Pass', notes: [] });
  }

  const flagRule = (
    rule: FirewallRuleRow,
    severity: 'Critical' | 'High' | 'Medium' | 'Low',
    category: string,
    issue: string,
    recommendation: string
  ) => {
    findings.push({
      ruleId: rule.id,
      ruleName: rule.rule_name,
      category,
      severity,
      issue,
      recommendation,
    });
    const entry = ruleStatusMap.get(rule.id);
    if (entry) {
      if (severity === 'Critical' || severity === 'High') {
        entry.status = 'Fail';
      } else if (entry.status !== 'Fail') {
        entry.status = 'Warning';
      }
      entry.notes.push(issue);
    }
  };

  for (const rule of activeRules) {
    const action = rule.action.toUpperCase();
    const src = rule.source_cidr.trim();
    const dst = rule.destination_cidr.trim();
    const port = rule.destination_port.trim().toLowerCase();
    const proto = rule.protocol.trim().toUpperCase();

    // 1. Overly permissive allow-any-any rules
    if (action === 'ALLOW' && (src === '0.0.0.0/0' || src.toLowerCase() === 'any') && (dst === '0.0.0.0/0' || dst.toLowerCase() === 'any') && (port === 'any' || port === '*')) {
      flagRule(
        rule,
        'Critical',
        'Overly Permissive Policy',
        `Rule "${rule.rule_name}" permits all traffic (${proto}) from ${src} to ${dst} on any port.`,
        'Restrict source/destination CIDRs and specify explicit application ports.'
      );
    }

    // 2. Unnecessary open risky ports
    const portList = port.split(',').map((p) => p.trim());
    for (const p of portList) {
      if (action === 'ALLOW' && RISKY_PORTS.has(p)) {
        const sev = p === '23' || p === '4444' || p === '31337' ? 'Critical' : 'High';
        flagRule(
          rule,
          sev,
          'Unnecessary Open Port',
          `Rule "${rule.rule_name}" allows risky/legacy port ${p}/${proto} from ${src}.`,
          p === '23' ? 'Disable Telnet (23) and enforce SSHv2 (22) from management jump hosts only.' : `Close or restrict port ${p} to an isolated management VLAN.`
        );
      }
    }

    // 3. Insecure management access exposed to 0.0.0.0/0
    if (action === 'ALLOW' && (src === '0.0.0.0/0' || src.toLowerCase() === 'any')) {
      for (const p of portList) {
        if (MGMT_PORTS.has(p)) {
          flagRule(
            rule,
            'High',
            'Insecure Management Access',
            `Management port ${p} is exposed to public source ${src} in rule "${rule.rule_name}".`,
            'Restrict management interfaces to dedicated admin subnet (e.g., 10.10.99.0/24) or VPN.'
          );
        }
      }
    }

    // 4. Duplicate rule detection
    const signature = `${rule.direction.toUpperCase()}|${action}|${proto}|${src}|${dst}|${port}`;
    const existing = seenSignatures.get(signature);
    if (existing) {
      flagRule(
        rule,
        'Medium',
        'Duplicate Firewall Rule',
        `Rule "${rule.rule_name}" duplicates rule "${existing}" (${signature}).`,
        'Consolidate or remove redundant rules to keep ACL evaluation deterministic.'
      );
    } else {
      seenSignatures.set(signature, rule.rule_name);
    }

    // 5. Suspicious egress / broad RFC1918 lateral rule
    if (action === 'ALLOW' && rule.direction.toUpperCase() === 'OUTBOUND' && (port === 'any' || port === '*') && dst === '0.0.0.0/0') {
      flagRule(
        rule,
        'Medium',
        'Suspicious Access Policy',
        `Unrestricted outbound rule "${rule.rule_name}" permits any protocol/port to the internet.`,
        'Apply egress filtering allowing only DNS, NTP, and approved HTTPS/TLS destinations.'
      );
    }
  }

  // 6. Missing default-deny inbound policy
  const inboundRules = activeRules.filter((r) => r.direction.toUpperCase() === 'INBOUND');
  const lastInbound = inboundRules[inboundRules.length - 1];
  const hasExplicitDefaultDeny =
    lastInbound &&
    lastInbound.action.toUpperCase() === 'DENY' &&
    (lastInbound.source_cidr === '0.0.0.0/0' || lastInbound.source_cidr.toLowerCase() === 'any') &&
    (lastInbound.destination_port.toLowerCase() === 'any' || lastInbound.destination_port === '*');

  if (!hasExplicitDefaultDeny) {
    findings.push({
      ruleId: null,
      ruleName: 'Ingress Chain Termination',
      category: 'Missing Default-Deny Policy',
      severity: 'High',
      issue: 'Inbound firewall chain does not terminate with an explicit DENY ANY ANY rule.',
      recommendation: 'Append a final explicit DENY INBOUND rule (0.0.0.0/0 -> 0.0.0.0/0 port any) with logging enabled.',
    });
  }

  const penalty = findings.reduce((sum, f) => {
    if (f.severity === 'Critical') return sum + 22;
    if (f.severity === 'High') return sum + 14;
    if (f.severity === 'Medium') return sum + 7;
    return sum + 3;
  }, 0);

  return {
    findings,
    ruleStatusMap,
    complianceScore: Math.max(0, Math.min(100, 100 - penalty)),
  };
}

export interface TrafficPacketInput {
  src_ip: string;
  dst_ip: string;
  src_port: number;
  dst_port: number;
  protocol: string;
  packet_size: number;
  packet_count: number;
  flags: string;
}

export function analyzeTrafficBatch(
  packets: TrafficPacketInput[],
  volumeThreshold = 500
): Array<TrafficPacketInput & { anomaly_flag: number; anomaly_reason: string }> {
  const srcTargetCounts = new Map<string, Set<number>>();
  const srcTotalHits = new Map<string, number>();

  for (const pkt of packets) {
    if (!srcTargetCounts.has(pkt.src_ip)) {
      srcTargetCounts.set(pkt.src_ip, new Set());
    }
    srcTargetCounts.get(pkt.src_ip)!.add(pkt.dst_port);
    srcTotalHits.set(pkt.src_ip, (srcTotalHits.get(pkt.src_ip) || 0) + 1);
  }

  return packets.map((pkt) => {
    const reasons: string[] = [];
    if (pkt.packet_count >= volumeThreshold) {
      reasons.push(`Traffic volume spike (${pkt.packet_count} pkts >= threshold ${volumeThreshold})`);
    }
    if (RISKY_PORTS.has(String(pkt.dst_port))) {
      reasons.push(`Suspicious destination port ${pkt.dst_port}/${pkt.protocol}`);
    }
    const distinctPorts = srcTargetCounts.get(pkt.src_ip)?.size || 0;
    if (distinctPorts >= 5) {
      reasons.push(`Port scan pattern (${distinctPorts} distinct ports probed from ${pkt.src_ip})`);
    }
    const repeatedHits = srcTotalHits.get(pkt.src_ip) || 0;
    if (repeatedHits >= 6 && (pkt.dst_port === 22 || pkt.flags.includes('SYN'))) {
      reasons.push(`Repeated connection attempts (${repeatedHits} flows from ${pkt.src_ip})`);
    }

    return {
      ...pkt,
      anomaly_flag: reasons.length > 0 ? 1 : 0,
      anomaly_reason: reasons.join('; '),
    };
  });
}

let dbInstance: DatabaseSync | null = null;

export function getDb(): DatabaseSync {
  if (dbInstance) return dbInstance;

  const dataDir = path.resolve(process.cwd(), 'data');
  if (!fs.existsSync(dataDir)) {
    fs.mkdirSync(dataDir, { recursive: true });
  }
  const dbPath = path.join(dataDir, 'netguard.db');
  const db = new DatabaseSync(dbPath);
  db.exec('PRAGMA foreign_keys = ON;');
  db.exec('PRAGMA journal_mode = WAL;');

  db.exec(`
    CREATE TABLE IF NOT EXISTS Users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      username TEXT NOT NULL UNIQUE,
      email TEXT NOT NULL UNIQUE,
      password_hash TEXT NOT NULL,
      role TEXT NOT NULL CHECK(role IN ('admin', 'operator', 'auditor')) DEFAULT 'operator',
      full_name TEXT NOT NULL,
      is_active INTEGER NOT NULL DEFAULT 1,
      created_at TEXT NOT NULL DEFAULT (datetime('now')),
      last_login TEXT
    );

    CREATE TABLE IF NOT EXISTS Devices (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      hostname TEXT NOT NULL UNIQUE,
      ip_address TEXT NOT NULL UNIQUE,
      mac_address TEXT NOT NULL,
      device_type TEXT NOT NULL CHECK(device_type IN ('Router', 'Switch', 'Firewall', 'Server')),
      vendor TEXT NOT NULL,
      os_version TEXT NOT NULL,
      location TEXT NOT NULL,
      status TEXT NOT NULL CHECK(status IN ('online', 'offline', 'degraded')) DEFAULT 'online',
      ssh_port INTEGER NOT NULL DEFAULT 22,
      ssh_username TEXT NOT NULL DEFAULT 'netops',
      ssh_secret_enc TEXT NOT NULL DEFAULT '',
      snmp_community_enc TEXT NOT NULL DEFAULT '',
      authorized INTEGER NOT NULL DEFAULT 1,
      last_seen TEXT NOT NULL DEFAULT (datetime('now')),
      created_at TEXT NOT NULL DEFAULT (datetime('now'))
    );

    CREATE TABLE IF NOT EXISTS Device_Configurations (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      device_id INTEGER NOT NULL,
      config_text TEXT NOT NULL,
      config_hash TEXT NOT NULL,
      template_name TEXT NOT NULL DEFAULT 'Baseline',
      version INTEGER NOT NULL DEFAULT 1,
      is_baseline INTEGER NOT NULL DEFAULT 0,
      deployed_by TEXT NOT NULL DEFAULT 'system',
      deployed_at TEXT NOT NULL DEFAULT (datetime('now')),
      status TEXT NOT NULL DEFAULT 'active',
      FOREIGN KEY(device_id) REFERENCES Devices(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS Configuration_Backups (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      device_id INTEGER NOT NULL,
      backup_label TEXT NOT NULL,
      config_text TEXT NOT NULL,
      config_hash TEXT NOT NULL,
      integrity_verified INTEGER NOT NULL DEFAULT 1,
      backup_type TEXT NOT NULL CHECK(backup_type IN ('auto', 'manual', 'pre-change')) DEFAULT 'manual',
      created_by TEXT NOT NULL DEFAULT 'system',
      created_at TEXT NOT NULL DEFAULT (datetime('now')),
      FOREIGN KEY(device_id) REFERENCES Devices(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS Configuration_Changes (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      device_id INTEGER NOT NULL,
      previous_hash TEXT NOT NULL,
      new_hash TEXT NOT NULL,
      previous_config TEXT NOT NULL,
      new_config TEXT NOT NULL,
      diff_summary TEXT NOT NULL,
      is_authorized INTEGER NOT NULL DEFAULT 0,
      severity TEXT NOT NULL CHECK(severity IN ('Critical', 'High', 'Medium', 'Low')) DEFAULT 'High',
      detected_at TEXT NOT NULL DEFAULT (datetime('now')),
      resolved INTEGER NOT NULL DEFAULT 0,
      resolved_by TEXT,
      FOREIGN KEY(device_id) REFERENCES Devices(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS Firewall_Rules (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      device_id INTEGER NOT NULL,
      rule_order INTEGER NOT NULL,
      rule_name TEXT NOT NULL,
      action TEXT NOT NULL CHECK(action IN ('ALLOW', 'DENY')),
      direction TEXT NOT NULL CHECK(direction IN ('INBOUND', 'OUTBOUND')),
      protocol TEXT NOT NULL,
      source_cidr TEXT NOT NULL,
      destination_cidr TEXT NOT NULL,
      destination_port TEXT NOT NULL,
      description TEXT NOT NULL DEFAULT '',
      enabled INTEGER NOT NULL DEFAULT 1,
      audit_status TEXT NOT NULL DEFAULT 'Pending',
      audit_findings TEXT NOT NULL DEFAULT '',
      last_audited_at TEXT,
      FOREIGN KEY(device_id) REFERENCES Devices(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS Security_Alerts (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      device_id INTEGER,
      title TEXT NOT NULL,
      description TEXT NOT NULL,
      category TEXT NOT NULL,
      severity TEXT NOT NULL CHECK(severity IN ('Critical', 'High', 'Medium', 'Low')),
      status TEXT NOT NULL CHECK(status IN ('Open', 'Acknowledged', 'Resolved')) DEFAULT 'Open',
      source_module TEXT NOT NULL,
      acknowledged_by TEXT,
      acknowledged_at TEXT,
      resolved_by TEXT,
      resolved_at TEXT,
      created_at TEXT NOT NULL DEFAULT (datetime('now')),
      FOREIGN KEY(device_id) REFERENCES Devices(id) ON DELETE SET NULL
    );

    CREATE TABLE IF NOT EXISTS Network_Traffic (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      src_ip TEXT NOT NULL,
      dst_ip TEXT NOT NULL,
      src_port INTEGER NOT NULL,
      dst_port INTEGER NOT NULL,
      protocol TEXT NOT NULL,
      packet_size INTEGER NOT NULL,
      packet_count INTEGER NOT NULL DEFAULT 1,
      flags TEXT NOT NULL DEFAULT 'ACK',
      anomaly_flag INTEGER NOT NULL DEFAULT 0,
      anomaly_reason TEXT NOT NULL DEFAULT '',
      captured_at TEXT NOT NULL DEFAULT (datetime('now'))
    );

    CREATE TABLE IF NOT EXISTS Audit_Logs (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id INTEGER,
      username TEXT NOT NULL,
      action TEXT NOT NULL,
      target_resource TEXT NOT NULL,
      details TEXT NOT NULL,
      ip_address TEXT NOT NULL DEFAULT '127.0.0.1',
      status TEXT NOT NULL DEFAULT 'SUCCESS',
      created_at TEXT NOT NULL DEFAULT (datetime('now'))
    );

    CREATE TABLE IF NOT EXISTS Network_Topologies (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      name TEXT NOT NULL UNIQUE,
      description TEXT NOT NULL,
      subnet_cidr TEXT NOT NULL,
      mode TEXT NOT NULL DEFAULT 'simulated-python',
      nodes_json TEXT NOT NULL,
      links_json TEXT NOT NULL,
      updated_at TEXT NOT NULL DEFAULT (datetime('now'))
    );

    CREATE TABLE IF NOT EXISTS System_Settings (
      setting_key TEXT PRIMARY KEY,
      setting_value TEXT NOT NULL,
      updated_at TEXT NOT NULL DEFAULT (datetime('now'))
    );
  `);

  seedInitialNetworkData(db);
  dbInstance = db;
  return db;
}

function seedInitialNetworkData(db: DatabaseSync): void {
  const deviceCountRow = db.prepare('SELECT COUNT(*) AS cnt FROM Devices').get() as { cnt: number };
  if (deviceCountRow.cnt > 0) return;

  const settingsInsert = db.prepare(
    'INSERT OR IGNORE INTO System_Settings (setting_key, setting_value) VALUES (?, ?)'
  );
  settingsInsert.run('authorized_subnets', '10.10.0.0/24, 192.168.50.0/24, 172.16.20.0/24');
  settingsInsert.run('simulation_mode', 'python_lightweight_sim');
  settingsInsert.run('integrity_check_interval_min', '15');
  settingsInsert.run('traffic_volume_threshold', '500');
  settingsInsert.run('require_explicit_change_confirm', 'true');

  const seedDevices = [
    {
      hostname: 'core-rtr-01',
      ip_address: '10.10.0.1',
      mac_address: '00:1B:44:11:3A:B7',
      device_type: 'Router',
      vendor: 'Cisco IOS-XE',
      os_version: '17.9.4a',
      location: 'DC-Rack-A1',
      status: 'online',
      ssh_port: 22,
      config: [
        'hostname core-rtr-01',
        'ip domain-name corp.netguard.local',
        'ip ssh version 2',
        'ip ssh time-out 60',
        'interface GigabitEthernet0/0/0',
        ' description Uplink-to-Edge-FW',
        ' ip address 10.10.0.1 255.255.255.0',
        ' no shutdown',
        'interface GigabitEthernet0/0/1',
        ' description Core-Trunk-SW01',
        ' ip address 10.10.1.1 255.255.255.0',
        ' no shutdown',
        'router ospf 10',
        ' router-id 10.10.0.1',
        ' network 10.10.0.0 0.0.0.255 area 0',
        ' network 10.10.1.0 0.0.0.255 area 0',
        'line vty 0 4',
        ' transport input ssh',
        ' login local',
        'end',
      ].join('\n'),
    },
    {
      hostname: 'ngfw-edge-01',
      ip_address: '10.10.0.2',
      mac_address: '00:1B:44:22:8C:10',
      device_type: 'Firewall',
      vendor: 'pfSense / OPNsense',
      os_version: '24.7-CE',
      location: 'DC-Perimeter-A2',
      status: 'online',
      ssh_port: 22,
      config: [
        'hostname ngfw-edge-01',
        'interface wan0',
        ' ip address dhcp',
        ' zone UNTRUST',
        'interface lan0',
        ' ip address 10.10.0.2 255.255.255.0',
        ' zone TRUST',
        'policy default-action deny log',
        'management ssh allow-subnet 10.10.99.0/24',
        'service telnet disable',
        'end',
      ].join('\n'),
    },
    {
      hostname: 'core-sw-01',
      ip_address: '10.10.0.10',
      mac_address: '00:1B:44:33:9D:44',
      device_type: 'Switch',
      vendor: 'Arista EOS',
      os_version: '4.30.2F',
      location: 'DC-Rack-A3',
      status: 'online',
      ssh_port: 22,
      config: [
        'hostname core-sw-01',
        'vlan 10',
        ' name CORP_USERS',
        'vlan 20',
        ' name SERVERS_PROD',
        'vlan 99',
        ' name MGMT_NET',
        'interface Ethernet1',
        ' switchport mode trunk',
        ' switchport trunk allowed vlan 10,20,99',
        'spanning-tree mode rapid-pvst',
        'management api http-commands',
        ' no shutdown',
        'end',
      ].join('\n'),
    },
    {
      hostname: 'dist-sw-02',
      ip_address: '10.10.0.11',
      mac_address: '00:1B:44:44:1F:82',
      device_type: 'Switch',
      vendor: 'Cisco Catalyst',
      os_version: '17.6.5',
      location: 'Floor-2-IDF',
      status: 'online',
      ssh_port: 22,
      config: [
        'hostname dist-sw-02',
        'vlan 10',
        ' name CORP_USERS',
        'interface GigabitEthernet1/0/1',
        ' switchport mode access',
        ' switchport access vlan 10',
        ' spanning-tree portfast',
        'line vty 0 4',
        ' transport input ssh',
        'end',
      ].join('\n'),
    },
    {
      hostname: 'srv-auth-01',
      ip_address: '10.10.0.20',
      mac_address: '00:1B:44:55:7A:C1',
      device_type: 'Server',
      vendor: 'Ubuntu LTS',
      os_version: '24.04',
      location: 'DC-Rack-B1',
      status: 'online',
      ssh_port: 22,
      config: [
        'hostname srv-auth-01',
        'sshd PermitRootLogin no',
        'sshd PasswordAuthentication no',
        'ufw default deny incoming',
        'ufw allow from 10.10.0.0/24 to any port 1812 proto udp',
        'service freeradius enabled',
        'end',
      ].join('\n'),
    },
    {
      hostname: 'srv-log-02',
      ip_address: '10.10.0.21',
      mac_address: '00:1B:44:66:4E:09',
      device_type: 'Server',
      vendor: 'Debian Linux',
      os_version: '12.6',
      location: 'DC-Rack-B2',
      status: 'offline',
      ssh_port: 22,
      config: [
        'hostname srv-log-02',
        'rsyslog listen udp 514',
        'rsyslog listen tcp 6514 tls',
        'sshd PermitRootLogin no',
        'end',
      ].join('\n'),
    },
  ];

  const insertDevice = db.prepare(`
    INSERT INTO Devices (hostname, ip_address, mac_address, device_type, vendor, os_version, location, status, ssh_port, ssh_username, ssh_secret_enc, snmp_community_enc, authorized, last_seen)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'netops', ?, ?, 1, datetime('now', ?))
  `);
  const insertConfig = db.prepare(`
    INSERT INTO Device_Configurations (device_id, config_text, config_hash, template_name, version, is_baseline, deployed_by, status)
    VALUES (?, ?, ?, 'Initial Baseline', 1, 1, 'system-init', 'active')
  `);
  const insertBackup = db.prepare(`
    INSERT INTO Configuration_Backups (device_id, backup_label, config_text, config_hash, integrity_verified, backup_type, created_by)
    VALUES (?, 'Golden Baseline Backup', ?, ?, 1, 'auto', 'system-init')
  `);

  const deviceIds: Record<string, number> = {};
  for (const d of seedDevices) {
    const offset = d.status === 'offline' ? '-48 minutes' : '-1 minutes';
    const res = insertDevice.run(
      d.hostname,
      d.ip_address,
      d.mac_address,
      d.device_type,
      d.vendor,
      d.os_version,
      d.location,
      d.status,
      d.ssh_port,
      encryptSecret('lab-ssh-credential'),
      encryptSecret('netguard-ro-v3'),
      offset
    );
    const devId = Number(res.lastInsertRowid);
    deviceIds[d.hostname] = devId;
    const hash = sha256(d.config);
    insertConfig.run(devId, d.config, hash);
    insertBackup.run(devId, d.config, hash);
  }

  // Seed Firewall Rules for ngfw-edge-01 (with realistic policies + intentional audit findings)
  const fwId = deviceIds['ngfw-edge-01'];
  const insertRule = db.prepare(`
    INSERT INTO Firewall_Rules (device_id, rule_order, rule_name, action, direction, protocol, source_cidr, destination_cidr, destination_port, description, enabled)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1)
  `);
  const sampleRules = [
    [10, 'ALLOW_HTTPS_PUBLIC', 'ALLOW', 'INBOUND', 'TCP', '0.0.0.0/0', '10.10.0.20/32', '443', 'Public HTTPS gateway to auth portal'],
    [20, 'ALLOW_SSH_PUBLIC_TEMP', 'ALLOW', 'INBOUND', 'TCP', '0.0.0.0/0', '10.10.0.0/24', '22', 'Temporary SSH access - needs subnet restriction'],
    [30, 'LEGACY_TELNET_ADMIN', 'ALLOW', 'INBOUND', 'TCP', '10.10.99.0/24', '10.10.0.1/32', '23', 'Legacy Telnet rule flagged for removal'],
    [40, 'ALLOW_HTTPS_PUBLIC_DUP', 'ALLOW', 'INBOUND', 'TCP', '0.0.0.0/0', '10.10.0.20/32', '443', 'Duplicate web rule created during migration'],
    [50, 'INTERNAL_RADIUS_AUTH', 'ALLOW', 'INBOUND', 'UDP', '10.10.0.0/24', '10.10.0.20/32', '1812', 'RADIUS authentication internal'],
    [60, 'ANY_OUTBOUND_EGRESS', 'ALLOW', 'OUTBOUND', 'ANY', '10.10.0.0/24', '0.0.0.0/0', 'any', 'Unrestricted outbound egress'],
  ] as const;

  for (const r of sampleRules) {
    insertRule.run(fwId, r[0], r[1], r[2], r[3], r[4], r[5], r[6], r[7], r[8]);
  }

  // Run initial firewall audit so rules have real audit status & findings
  const seededRules = db.prepare('SELECT * FROM Firewall_Rules WHERE device_id = ?').all(fwId) as unknown as FirewallRuleRow[];
  const auditResult = auditFirewallRules(seededRules);
  const updateRuleAudit = db.prepare(`
    UPDATE Firewall_Rules SET audit_status = ?, audit_findings = ?, last_audited_at = datetime('now') WHERE id = ?
  `);
  for (const [ruleId, statusObj] of auditResult.ruleStatusMap.entries()) {
    updateRuleAudit.run(statusObj.status, statusObj.notes.join(' | '), ruleId);
  }

  // Seed realistic Network Traffic records
  const sampleTraffic: TrafficPacketInput[] = [
    { src_ip: '10.10.0.10', dst_ip: '10.10.0.20', src_port: 51422, dst_port: 443, protocol: 'HTTPS', packet_size: 1420, packet_count: 145, flags: 'ACK' },
    { src_ip: '10.10.0.11', dst_ip: '10.10.0.20', src_port: 53910, dst_port: 1812, protocol: 'UDP', packet_size: 256, packet_count: 42, flags: 'DATA' },
    { src_ip: '10.10.0.1', dst_ip: '10.10.0.2', src_port: 49200, dst_port: 22, protocol: 'SSH', packet_size: 512, packet_count: 28, flags: 'ACK' },
    { src_ip: '10.10.0.20', dst_ip: '8.8.8.8', src_port: 55102, dst_port: 53, protocol: 'DNS', packet_size: 98, packet_count: 85, flags: 'QUERY' },
    { src_ip: '10.10.0.1', dst_ip: '10.10.0.10', src_port: 0, dst_port: 0, protocol: 'ICMP', packet_size: 64, packet_count: 12, flags: 'ECHO' },
    { src_ip: '192.168.50.88', dst_ip: '10.10.0.2', src_port: 41200, dst_port: 23, protocol: 'TCP', packet_size: 74, packet_count: 68, flags: 'SYN' },
    { src_ip: '192.168.50.88', dst_ip: '10.10.0.2', src_port: 41201, dst_port: 445, protocol: 'TCP', packet_size: 74, packet_count: 92, flags: 'SYN' },
    { src_ip: '172.16.20.44', dst_ip: '10.10.0.20', src_port: 61004, dst_port: 4444, protocol: 'TCP', packet_size: 1280, packet_count: 640, flags: 'PSH,ACK' },
  ];
  const analyzedTraffic = analyzeTrafficBatch(sampleTraffic, 500);
  const insertTraffic = db.prepare(`
    INSERT INTO Network_Traffic (src_ip, dst_ip, src_port, dst_port, protocol, packet_size, packet_count, flags, anomaly_flag, anomaly_reason, captured_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, datetime('now', ?))
  `);
  analyzedTraffic.forEach((t, idx) => {
    insertTraffic.run(
      t.src_ip,
      t.dst_ip,
      t.src_port,
      t.dst_port,
      t.protocol,
      t.packet_size,
      t.packet_count,
      t.flags,
      t.anomaly_flag,
      t.anomaly_reason,
      `-${(analyzedTraffic.length - idx) * 3} minutes`
    );
  });

  // Seed initial Security Alerts derived from real seeded state
  const insertAlert = db.prepare(`
    INSERT INTO Security_Alerts (device_id, title, description, category, severity, status, source_module)
    VALUES (?, ?, ?, ?, ?, 'Open', ?)
  `);
  insertAlert.run(
    fwId,
    'Insecure Legacy Telnet Rule Active',
    'Firewall rule LEGACY_TELNET_ADMIN allows port 23/TCP. Disable Telnet and migrate management to SSHv2.',
    'Firewall Audit',
    'Critical',
    'Firewall Auditing Engine'
  );
  insertAlert.run(
    fwId,
    'Missing Explicit Default-Deny Inbound Rule',
    'Ingress chain on ngfw-edge-01 lacks a terminating explicit DENY ANY ANY rule.',
    'Firewall Audit',
    'High',
    'Firewall Auditing Engine'
  );
  insertAlert.run(
    deviceIds['srv-log-02'],
    'Syslog Server Unreachable (srv-log-02)',
    'Device 10.10.0.21 missed consecutive health probes for 48 minutes.',
    'Device Offline',
    'Medium',
    'Device Discovery & Monitor'
  );
  insertAlert.run(
    deviceIds['srv-auth-01'],
    'High-Volume Suspicious Port 4444 Flow',
    'Detected 640 packets from 172.16.20.44 targeting port 4444/TCP on 10.10.0.20.',
    'Traffic Anomaly',
    'Critical',
    'Network Traffic Monitor'
  );

  // Seed Topology
  const nodes = [
    { id: 'ngfw-edge-01', label: 'ngfw-edge-01', ip: '10.10.0.2', type: 'Firewall', x: 140, y: 150, status: 'online' },
    { id: 'core-rtr-01', label: 'core-rtr-01', ip: '10.10.0.1', type: 'Router', x: 340, y: 150, status: 'online' },
    { id: 'core-sw-01', label: 'core-sw-01', ip: '10.10.0.10', type: 'Switch', x: 540, y: 150, status: 'online' },
    { id: 'dist-sw-02', label: 'dist-sw-02', ip: '10.10.0.11', type: 'Switch', x: 740, y: 70, status: 'online' },
    { id: 'srv-auth-01', label: 'srv-auth-01', ip: '10.10.0.20', type: 'Server', x: 740, y: 155, status: 'online' },
    { id: 'srv-log-02', label: 'srv-log-02', ip: '10.10.0.21', type: 'Server', x: 740, y: 240, status: 'offline' },
  ];
  const links = [
    { source: 'ngfw-edge-01', target: 'core-rtr-01', label: '10GbE Trunk' },
    { source: 'core-rtr-01', target: 'core-sw-01', label: 'OSPF Area 0' },
    { source: 'core-sw-01', target: 'dist-sw-02', label: 'VLAN 10,99' },
    { source: 'core-sw-01', target: 'srv-auth-01', label: 'VLAN 20' },
    { source: 'core-sw-01', target: 'srv-log-02', label: 'VLAN 20 (Down)' },
  ];
  db.prepare(`
    INSERT INTO Network_Topologies (name, description, subnet_cidr, mode, nodes_json, links_json)
    VALUES ('Enterprise Core Campus Lab', 'Simulated segmented enterprise topology (Perimeter -> Core -> Distribution/Servers)', '10.10.0.0/24', 'simulated-python', ?, ?)
  `).run(JSON.stringify(nodes), JSON.stringify(links));

  db.prepare(`
    INSERT INTO Audit_Logs (username, action, target_resource, details, ip_address, status)
    VALUES ('system', 'INITIALIZE_LAB', 'SQLite Database', 'Seeded 6 simulated enterprise devices, baseline SHA-256 hashes, firewall rules, and traffic flows.', '127.0.0.1', 'SUCCESS')
  `).run();
}
