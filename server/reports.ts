import PDFDocument from 'pdfkit';
import type { DatabaseSync } from 'node:sqlite';
import { auditFirewallRules, type FirewallRuleRow } from './db.ts';

function sanitizeCsvCell(value: unknown): string {
  const str = String(value ?? '');
  const trimmed = str.replace(/\r?\n/g, ' ');
  const safe = /^[=+\-@]/.test(trimmed) ? `'${trimmed}` : trimmed;
  if (safe.includes(',') || safe.includes('"')) {
    return `"${safe.replace(/"/g, '""')}"`;
  }
  return safe;
}

export function buildCsvReport(db: DatabaseSync, section: string): { filename: string; content: string } {
  if (section === 'devices') {
    const rows = db.prepare(`
      SELECT id, hostname, ip_address, mac_address, device_type, vendor, os_version, location, status, last_seen
      FROM Devices ORDER BY id ASC
    `).all() as Array<Record<string, unknown>>;
    const headers = ['ID', 'Hostname', 'IP Address', 'MAC Address', 'Type', 'Vendor', 'OS Version', 'Location', 'Status', 'Last Seen'];
    const lines = [headers.join(',')];
    for (const r of rows) {
      lines.push([r.id, r.hostname, r.ip_address, r.mac_address, r.device_type, r.vendor, r.os_version, r.location, r.status, r.last_seen].map(sanitizeCsvCell).join(','));
    }
    return { filename: 'netguard_device_inventory.csv', content: lines.join('\n') };
  }

  if (section === 'changes') {
    const rows = db.prepare(`
      SELECT c.id, d.hostname, c.previous_hash, c.new_hash, c.diff_summary, c.is_authorized, c.severity, c.detected_at, c.resolved
      FROM Configuration_Changes c JOIN Devices d ON d.id = c.device_id
      ORDER BY c.detected_at DESC
    `).all() as Array<Record<string, unknown>>;
    const headers = ['ID', 'Device', 'Previous SHA-256', 'New SHA-256', 'Diff Summary', 'Authorized', 'Severity', 'Detected At', 'Resolved'];
    const lines = [headers.join(',')];
    for (const r of rows) {
      lines.push([r.id, r.hostname, r.previous_hash, r.new_hash, r.diff_summary, r.is_authorized ? 'Yes' : 'No', r.severity, r.detected_at, r.resolved ? 'Yes' : 'No'].map(sanitizeCsvCell).join(','));
    }
    return { filename: 'netguard_config_changes.csv', content: lines.join('\n') };
  }

  if (section === 'firewall') {
    const rows = db.prepare(`
      SELECT f.id, d.hostname, f.rule_order, f.rule_name, f.action, f.direction, f.protocol, f.source_cidr, f.destination_cidr, f.destination_port, f.audit_status, f.audit_findings
      FROM Firewall_Rules f JOIN Devices d ON d.id = f.device_id
      ORDER BY f.rule_order ASC
    `).all() as Array<Record<string, unknown>>;
    const headers = ['ID', 'Device', 'Order', 'Rule Name', 'Action', 'Direction', 'Protocol', 'Source CIDR', 'Destination CIDR', 'Port', 'Audit Status', 'Findings'];
    const lines = [headers.join(',')];
    for (const r of rows) {
      lines.push([r.id, r.hostname, r.rule_order, r.rule_name, r.action, r.direction, r.protocol, r.source_cidr, r.destination_cidr, r.destination_port, r.audit_status, r.audit_findings].map(sanitizeCsvCell).join(','));
    }
    return { filename: 'netguard_firewall_audit.csv', content: lines.join('\n') };
  }

  if (section === 'alerts') {
    const rows = db.prepare(`
      SELECT a.id, COALESCE(d.hostname, 'Global') AS hostname, a.title, a.category, a.severity, a.status, a.source_module, a.created_at, a.resolved_at
      FROM Security_Alerts a LEFT JOIN Devices d ON d.id = a.device_id
      ORDER BY a.created_at DESC
    `).all() as Array<Record<string, unknown>>;
    const headers = ['ID', 'Device', 'Title', 'Category', 'Severity', 'Status', 'Source Module', 'Created At', 'Resolved At'];
    const lines = [headers.join(',')];
    for (const r of rows) {
      lines.push([r.id, r.hostname, r.title, r.category, r.severity, r.status, r.source_module, r.created_at, r.resolved_at || ''].map(sanitizeCsvCell).join(','));
    }
    return { filename: 'netguard_security_alerts.csv', content: lines.join('\n') };
  }

  // Traffic default
  const rows = db.prepare(`
    SELECT id, src_ip, dst_ip, src_port, dst_port, protocol, packet_size, packet_count, flags, anomaly_flag, anomaly_reason, captured_at
    FROM Network_Traffic ORDER BY captured_at DESC
  `).all() as Array<Record<string, unknown>>;
  const headers = ['ID', 'Source IP', 'Destination IP', 'Src Port', 'Dst Port', 'Protocol', 'Bytes/Pkt', 'Packets', 'Flags', 'Anomaly', 'Reason', 'Captured At'];
  const lines = [headers.join(',')];
  for (const r of rows) {
    lines.push([r.id, r.src_ip, r.dst_ip, r.src_port, r.dst_port, r.protocol, r.packet_size, r.packet_count, r.flags, r.anomaly_flag ? 'YES' : 'NO', r.anomaly_reason, r.captured_at].map(sanitizeCsvCell).join(','));
  }
  return { filename: 'netguard_network_traffic.csv', content: lines.join('\n') };
}

export function computeSecurityHealthScore(db: DatabaseSync): {
  score: number;
  totalDevices: number;
  activeDevices: number;
  offlineDevices: number;
  configChanges: number;
  unauthorizedDrifts: number;
  openAlerts: number;
  criticalAlerts: number;
  firewallCompliance: number;
} {
  const devices = db.prepare('SELECT status FROM Devices').all() as Array<{ status: string }>;
  const totalDevices = devices.length;
  const activeDevices = devices.filter((d) => d.status === 'online').length;
  const offlineDevices = devices.filter((d) => d.status === 'offline').length;

  const configChanges = (db.prepare('SELECT COUNT(*) AS cnt FROM Configuration_Changes').get() as { cnt: number }).cnt;
  const unauthorizedDrifts = (db.prepare('SELECT COUNT(*) AS cnt FROM Configuration_Changes WHERE is_authorized = 0 AND resolved = 0').get() as { cnt: number }).cnt;
  const openAlerts = (db.prepare("SELECT COUNT(*) AS cnt FROM Security_Alerts WHERE status != 'Resolved'").get() as { cnt: number }).cnt;
  const criticalAlerts = (db.prepare("SELECT COUNT(*) AS cnt FROM Security_Alerts WHERE severity = 'Critical' AND status != 'Resolved'").get() as { cnt: number }).cnt;

  const rules = db.prepare('SELECT * FROM Firewall_Rules').all() as unknown as FirewallRuleRow[];
  const fwAudit = rules.length > 0 ? auditFirewallRules(rules) : { complianceScore: 100 };
  const firewallCompliance = fwAudit.complianceScore;

  const deviceAvailability = totalDevices > 0 ? (activeDevices / totalDevices) * 100 : 100;
  const driftPenalty = unauthorizedDrifts * 12;
  const alertPenalty = criticalAlerts * 10 + Math.max(0, openAlerts - criticalAlerts) * 3;
  const rawScore = 0.35 * deviceAvailability + 0.45 * firewallCompliance + 0.2 * 100 - driftPenalty - alertPenalty;

  return {
    score: Math.max(0, Math.min(100, Math.round(rawScore))),
    totalDevices,
    activeDevices,
    offlineDevices,
    configChanges,
    unauthorizedDrifts,
    openAlerts,
    criticalAlerts,
    firewallCompliance,
  };
}

export async function generateSecurityReportPdf(db: DatabaseSync, section: string, generatedBy: string): Promise<Buffer> {
  const doc = new PDFDocument({ margin: 48, size: 'A4' });
  const chunks: Buffer[] = [];
  doc.on('data', (chunk: Buffer) => chunks.push(chunk));

  const done = new Promise<Buffer>((resolve, reject) => {
    doc.on('end', () => resolve(Buffer.concat(chunks)));
    doc.on('error', reject);
  });

  const stats = computeSecurityHealthScore(db);
  const generatedAt = new Date().toISOString().replace('T', ' ').slice(0, 19) + ' UTC';

  // Header Banner
  doc.rect(0, 0, doc.page.width, 90).fill('#0F172A');
  doc.fillColor('#FFFFFF').fontSize(18).font('Helvetica-Bold').text('Automated Network Configuration & Security Audit Report', 48, 28);
  doc.fillColor('#93C5FD').fontSize(10).font('Helvetica').text(`Scope: ${section.toUpperCase()}  |  Generated: ${generatedAt}  |  Auditor: ${generatedBy}`, 48, 56);

  doc.moveDown(3);
  doc.y = 110;

  // Executive Posture Summary
  doc.fillColor('#0F172A').fontSize(13).font('Helvetica-Bold').text('1. Executive Security Assessment');
  doc.moveDown(0.4);
  doc.fontSize(10).font('Helvetica').fillColor('#334155');
  doc.text(`Overall Security Health Score: ${stats.score}/100`);
  doc.text(`Network Inventory: ${stats.totalDevices} Total Devices (${stats.activeDevices} Active, ${stats.offlineDevices} Offline)`);
  doc.text(`Firewall Compliance Score: ${stats.firewallCompliance}/100`);
  doc.text(`Unresolved Security Alerts: ${stats.openAlerts} (${stats.criticalAlerts} Critical)`);
  doc.text(`Unauthorized Configuration Drifts (Unresolved): ${stats.unauthorizedDrifts}`);
  doc.moveDown(1);

  if (section === 'full' || section === 'devices') {
    doc.fillColor('#0F172A').fontSize(13).font('Helvetica-Bold').text('2. Managed Network Device Inventory');
    doc.moveDown(0.4);
    const devices = db.prepare('SELECT hostname, ip_address, device_type, vendor, os_version, status, last_seen FROM Devices ORDER BY id ASC').all() as Array<Record<string, string>>;
    doc.fontSize(9).font('Helvetica').fillColor('#1E293B');
    for (const d of devices) {
      doc.text(`• ${d.hostname} (${d.ip_address}) — ${d.device_type} | ${d.vendor} ${d.os_version} | Status: ${d.status.toUpperCase()} | Last Seen: ${d.last_seen}`);
    }
    doc.moveDown(1);
  }

  if (section === 'full' || section === 'firewall') {
    doc.fillColor('#0F172A').fontSize(13).font('Helvetica-Bold').text('3. Firewall Security Audit Findings');
    doc.moveDown(0.4);
    const rules = db.prepare('SELECT * FROM Firewall_Rules').all() as unknown as FirewallRuleRow[];
    const audit = auditFirewallRules(rules);
    doc.fontSize(9).font('Helvetica').fillColor('#1E293B');
    if (audit.findings.length === 0) {
      doc.text('No firewall policy violations detected.');
    } else {
      for (const f of audit.findings) {
        doc.fillColor('#B91C1C').font('Helvetica-Bold').text(`[${f.severity}] ${f.category} — ${f.ruleName}`);
        doc.fillColor('#334155').font('Helvetica').text(`   Issue: ${f.issue}`);
        doc.text(`   Remediation: ${f.recommendation}`);
        doc.moveDown(0.3);
      }
    }
    doc.moveDown(0.8);
  }

  if (section === 'full' || section === 'changes') {
    doc.fillColor('#0F172A').fontSize(13).font('Helvetica-Bold').text('4. Configuration Change & Integrity History');
    doc.moveDown(0.4);
    const changes = db.prepare(`
      SELECT d.hostname, c.diff_summary, c.is_authorized, c.severity, c.detected_at, c.new_hash
      FROM Configuration_Changes c JOIN Devices d ON d.id = c.device_id
      ORDER BY c.detected_at DESC LIMIT 15
    `).all() as Array<Record<string, unknown>>;
    doc.fontSize(9).font('Helvetica').fillColor('#1E293B');
    if (changes.length === 0) {
      doc.text('No configuration drift events recorded.');
    } else {
      for (const c of changes) {
        doc.text(`• [${c.detected_at}] ${c.hostname} — ${c.is_authorized ? 'Authorized' : 'UNAUTHORIZED DRIFT'} (${c.severity}) | ${c.diff_summary} | SHA-256: ${String(c.new_hash).slice(0, 16)}...`);
      }
    }
    doc.moveDown(1);
  }

  if (section === 'full' || section === 'alerts') {
    doc.fillColor('#0F172A').fontSize(13).font('Helvetica-Bold').text('5. Security Alerts & Incident Log');
    doc.moveDown(0.4);
    const alerts = db.prepare(`
      SELECT a.title, a.category, a.severity, a.status, a.created_at, COALESCE(d.hostname, 'Global') AS hostname
      FROM Security_Alerts a LEFT JOIN Devices d ON d.id = a.device_id
      ORDER BY a.created_at DESC LIMIT 20
    `).all() as Array<Record<string, string>>;
    doc.fontSize(9).font('Helvetica').fillColor('#1E293B');
    for (const a of alerts) {
      doc.text(`• [${a.severity} / ${a.status}] ${a.title} (${a.hostname}) — ${a.category} @ ${a.created_at}`);
    }
    doc.moveDown(1);
  }

  if (section === 'full' || section === 'traffic') {
    doc.fillColor('#0F172A').fontSize(13).font('Helvetica-Bold').text('6. Network Traffic & Anomaly Summary');
    doc.moveDown(0.4);
    const trafficStats = db.prepare(`
      SELECT protocol, COUNT(*) AS flows, SUM(packet_count) AS total_packets, SUM(anomaly_flag) AS anomalies
      FROM Network_Traffic GROUP BY protocol ORDER BY total_packets DESC
    `).all() as Array<Record<string, unknown>>;
    doc.fontSize(9).font('Helvetica').fillColor('#1E293B');
    for (const t of trafficStats) {
      doc.text(`• Protocol ${t.protocol}: ${t.flows} flows, ${t.total_packets} packets, ${t.anomalies} flagged anomalies`);
    }
  }

  doc.end();
  return done;
}
