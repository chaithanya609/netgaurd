import 'dotenv/config';
import express, { type NextFunction, type Request, type Response } from 'express';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import {
  analyzeTrafficBatch,
  auditFirewallRules,
  computeConfigDiff,
  encryptSecret,
  getDb,
  hashPassword,
  sha256,
  signSessionToken,
  verifyPassword,
  verifySessionToken,
  type FirewallRuleRow,
  type SessionPayload,
  type TrafficPacketInput,
} from './server/db.ts';
import {
  buildSimulatedAnsibleOutput,
  CONFIG_TEMPLATES,
  generateSimulatedTrafficScenario,
  getSimulatedSubnetCandidates,
  validateConfigurationText,
} from './server/automation.ts';
import { buildCsvReport, computeSecurityHealthScore, generateSecurityReportPdf } from './server/reports.ts';
import { getMongoStatus, initMongoConnection, scheduleMongoSync, syncAllCollectionsToMongo } from './server/mongoSync.ts';

interface AuthenticatedRequest extends Request {
  user?: SessionPayload;
}

const db = getDb();
const app = express();
app.set('trust proxy', 1);
app.use(express.json({ limit: '1mb' }));

// Automatically mirror every successful database mutation to MongoDB when MONGODB_URI is active
app.use('/api', (req, res, next) => {
  if (['POST', 'PUT', 'PATCH', 'DELETE'].includes(req.method)) {
    res.on('finish', () => {
      if (res.statusCode < 400) {
        scheduleMongoSync(db);
      }
    });
  }
  next();
});

function logAudit(
  user: SessionPayload | undefined,
  action: string,
  targetResource: string,
  details: string,
  ipAddress: string,
  status = 'SUCCESS'
): void {
  db.prepare(`
    INSERT INTO Audit_Logs (user_id, username, action, target_resource, details, ip_address, status)
    VALUES (?, ?, ?, ?, ?, ?, ?)
  `).run(user?.userId ?? null, user?.username ?? 'anonymous', action, targetResource, details, ipAddress, status);
}

function getClientIp(req: Request): string {
  const fwd = req.headers['x-forwarded-for'];
  if (typeof fwd === 'string' && fwd.length > 0) {
    return fwd.split(',')[0].trim();
  }
  return req.ip || '127.0.0.1';
}

function requireAuth(req: AuthenticatedRequest, res: Response, next: NextFunction): void {
  const authHeader = req.headers.authorization;
  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    res.status(401).json({ error: 'Authentication required.' });
    return;
  }
  const token = authHeader.slice(7).trim();
  const payload = verifySessionToken(token);
  if (!payload) {
    res.status(401).json({ error: 'Invalid or expired session token.' });
    return;
  }
  const dbUser = db.prepare('SELECT id, username, role, full_name, is_active FROM Users WHERE id = ?').get(payload.userId) as
    | { id: number; username: string; role: 'admin' | 'operator' | 'auditor'; full_name: string; is_active: number }
    | undefined;
  if (!dbUser || dbUser.is_active !== 1) {
    res.status(401).json({ error: 'Account is inactive or no longer exists.' });
    return;
  }
  req.user = {
    ...payload,
    role: dbUser.role,
    username: dbUser.username,
    fullName: dbUser.full_name,
  };
  next();
}

function requireCsrf(req: AuthenticatedRequest, res: Response, next: NextFunction): void {
  if (['GET', 'HEAD', 'OPTIONS'].includes(req.method)) {
    next();
    return;
  }
  const csrfHeader = req.headers['x-csrf-token'];
  if (!req.user || typeof csrfHeader !== 'string' || csrfHeader !== req.user.csrfToken) {
    res.status(403).json({ error: 'CSRF validation failed.' });
    return;
  }
  next();
}

function requireRole(...roles: Array<'admin' | 'operator' | 'auditor'>) {
  return (req: AuthenticatedRequest, res: Response, next: NextFunction): void => {
    if (!req.user || !roles.includes(req.user.role)) {
      logAudit(req.user, 'ACCESS_DENIED', req.path, `Role ${req.user?.role || 'none'} lacks permission`, getClientIp(req), 'DENIED');
      res.status(403).json({ error: 'Insufficient role permissions for this operation.' });
      return;
    }
    next();
  };
}

function isValidIpv4(ip: string): boolean {
  const parts = ip.trim().split('.');
  if (parts.length !== 4) return false;
  return parts.every((p) => /^\d+$/.test(p) && Number(p) >= 0 && Number(p) <= 255);
}

// ---------- AUTHENTICATION ROUTES ----------

app.get('/api/auth/status', (_req, res) => {
  const row = db.prepare('SELECT COUNT(*) AS cnt FROM Users').get() as { cnt: number };
  res.json({
    initialized: row.cnt > 0,
    requiresSetupPasscode: Boolean(process.env.ADMIN_SETUP_PASSCODE && process.env.ADMIN_SETUP_PASSCODE.trim().length > 0),
  });
});

app.post('/api/auth/bootstrap-admin', (req, res) => {
  const countRow = db.prepare('SELECT COUNT(*) AS cnt FROM Users').get() as { cnt: number };
  if (countRow.cnt > 0) {
    res.status(409).json({ error: 'Administrator account already initialized. Please sign in.' });
    return;
  }

  const { username, email, fullName, password, setupPasscode } = req.body ?? {};
  const envPasscode = process.env.ADMIN_SETUP_PASSCODE?.trim();
  if (envPasscode && envPasscode.length > 0) {
    const a = Buffer.from(String(setupPasscode || ''), 'utf8');
    const b = Buffer.from(envPasscode, 'utf8');
    if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
      res.status(403).json({ error: 'Invalid administrator setup passcode.' });
      return;
    }
  }

  if (
    typeof username !== 'string' ||
    !/^[a-zA-Z0-9_.-]{3,32}$/.test(username.trim()) ||
    typeof email !== 'string' ||
    !email.includes('@') ||
    typeof fullName !== 'string' ||
    fullName.trim().length < 2 ||
    typeof password !== 'string' ||
    password.length < 8
  ) {
    res.status(400).json({ error: 'Valid username (3-32 chars), email, full name, and password (8+ chars) are required.' });
    return;
  }

  const passHash = hashPassword(password);
  const result = db.prepare(`
    INSERT INTO Users (username, email, password_hash, role, full_name, last_login)
    VALUES (?, ?, ?, 'admin', ?, datetime('now'))
  `).run(username.trim(), email.trim().toLowerCase(), passHash, fullName.trim());

  const userId = Number(result.lastInsertRowid);
  const session = signSessionToken({
    userId,
    username: username.trim(),
    role: 'admin',
    fullName: fullName.trim(),
  });

  logAudit(
    { userId, username: username.trim(), role: 'admin', fullName: fullName.trim(), csrfToken: session.csrfToken, exp: session.exp },
    'BOOTSTRAP_ADMIN',
    `user:${username.trim()}`,
    'Initialized primary system administrator account',
    getClientIp(req)
  );

  res.status(201).json({
    token: session.token,
    csrfToken: session.csrfToken,
    user: { id: userId, username: username.trim(), email: email.trim().toLowerCase(), role: 'admin', fullName: fullName.trim() },
  });
});

app.post('/api/auth/register', (req, res) => {
  const countRow = db.prepare('SELECT COUNT(*) AS cnt FROM Users').get() as { cnt: number };
  if (countRow.cnt === 0) {
    res.status(400).json({ error: 'No administrator exists yet. Complete initial administrator setup first.' });
    return;
  }

  const { username, email, fullName, password, requestedRole } = req.body ?? {};
  if (
    typeof username !== 'string' ||
    !/^[a-zA-Z0-9_.-]{3,32}$/.test(username.trim()) ||
    typeof email !== 'string' ||
    !email.includes('@') ||
    typeof fullName !== 'string' ||
    fullName.trim().length < 2 ||
    typeof password !== 'string' ||
    password.length < 8
  ) {
    res.status(400).json({ error: 'Valid username (3-32 chars), email, full name, and password (8+ chars) are required.' });
    return;
  }

  const existing = db.prepare('SELECT id FROM Users WHERE username = ? OR email = ?').get(username.trim(), email.trim().toLowerCase());
  if (existing) {
    res.status(409).json({ error: 'Username or email is already registered.' });
    return;
  }

  // Public registration can only choose operator or auditor, never admin
  const safeRole: 'operator' | 'auditor' = requestedRole === 'auditor' ? 'auditor' : 'operator';
  const passHash = hashPassword(password);
  const result = db.prepare(`
    INSERT INTO Users (username, email, password_hash, role, full_name, last_login)
    VALUES (?, ?, ?, ?, ?, datetime('now'))
  `).run(username.trim(), email.trim().toLowerCase(), passHash, safeRole, fullName.trim());

  const userId = Number(result.lastInsertRowid);
  const session = signSessionToken({
    userId,
    username: username.trim(),
    role: safeRole,
    fullName: fullName.trim(),
  });

  logAudit(
    { userId, username: username.trim(), role: safeRole, fullName: fullName.trim(), csrfToken: session.csrfToken, exp: session.exp },
    'USER_REGISTER',
    `user:${username.trim()}`,
    `Registered new ${safeRole} account`,
    getClientIp(req)
  );

  res.status(201).json({
    token: session.token,
    csrfToken: session.csrfToken,
    user: { id: userId, username: username.trim(), email: email.trim().toLowerCase(), role: safeRole, fullName: fullName.trim() },
  });
});

app.post('/api/auth/login', (req, res) => {
  const { identifier, password } = req.body ?? {};
  if (typeof identifier !== 'string' || typeof password !== 'string' || !identifier.trim() || !password) {
    res.status(400).json({ error: 'Username/email and password are required.' });
    return;
  }

  const user = db.prepare(`
    SELECT id, username, email, password_hash, role, full_name, is_active
    FROM Users WHERE username = ? OR email = ?
  `).get(identifier.trim(), identifier.trim().toLowerCase()) as
    | { id: number; username: string; email: string; password_hash: string; role: 'admin' | 'operator' | 'auditor'; full_name: string; is_active: number }
    | undefined;

  if (!user || !verifyPassword(password, user.password_hash)) {
    logAudit(undefined, 'LOGIN_FAILED', `user:${identifier.trim()}`, 'Invalid credentials supplied', getClientIp(req), 'FAILURE');
    res.status(401).json({ error: 'Invalid credentials.' });
    return;
  }
  if (user.is_active !== 1) {
    res.status(403).json({ error: 'Account is disabled by administrator.' });
    return;
  }

  db.prepare("UPDATE Users SET last_login = datetime('now') WHERE id = ?").run(user.id);
  const session = signSessionToken({
    userId: user.id,
    username: user.username,
    role: user.role,
    fullName: user.full_name,
  });

  logAudit(
    { userId: user.id, username: user.username, role: user.role, fullName: user.full_name, csrfToken: session.csrfToken, exp: session.exp },
    'LOGIN',
    `user:${user.username}`,
    'Authenticated session started',
    getClientIp(req)
  );

  res.json({
    token: session.token,
    csrfToken: session.csrfToken,
    user: { id: user.id, username: user.username, email: user.email, role: user.role, fullName: user.full_name },
  });
});

app.get('/api/auth/me', requireAuth, (req: AuthenticatedRequest, res) => {
  res.json({
    user: {
      id: req.user!.userId,
      username: req.user!.username,
      role: req.user!.role,
      fullName: req.user!.fullName,
    },
    csrfToken: req.user!.csrfToken,
  });
});

// ---------- PROTECTED DASHBOARD & TOPOLOGY ----------

app.get('/api/dashboard', requireAuth, (_req, res) => {
  const posture = computeSecurityHealthScore(db);
  const protocolDist = db.prepare(`
    SELECT protocol, COUNT(*) AS flows, SUM(packet_count) AS packets
    FROM Network_Traffic GROUP BY protocol ORDER BY packets DESC
  `).all();

  const trafficTimeline = db.prepare(`
    SELECT strftime('%H:%M', captured_at) AS bucket,
           SUM(packet_count) AS packets,
           SUM(CASE WHEN anomaly_flag = 1 THEN packet_count ELSE 0 END) AS anomalous_packets
    FROM Network_Traffic
    GROUP BY bucket
    ORDER BY captured_at ASC
    LIMIT 12
  `).all();

  const alertSeverityDist = db.prepare(`
    SELECT severity, COUNT(*) AS count
    FROM Security_Alerts WHERE status != 'Resolved'
    GROUP BY severity
  `).all();

  const recentActivities = db.prepare(`
    SELECT id, username, action, target_resource, details, status, created_at
    FROM Audit_Logs ORDER BY id DESC LIMIT 10
  `).all();

  const recentAlerts = db.prepare(`
    SELECT a.id, a.title, a.category, a.severity, a.status, a.created_at, COALESCE(d.hostname, 'Global') AS hostname
    FROM Security_Alerts a LEFT JOIN Devices d ON d.id = a.device_id
    ORDER BY a.id DESC LIMIT 6
  `).all();

  res.json({
    posture,
    protocolDist,
    trafficTimeline,
    alertSeverityDist,
    recentActivities,
    recentAlerts,
  });
});

app.get('/api/topology', requireAuth, (_req, res) => {
  const topo = db.prepare('SELECT * FROM Network_Topologies ORDER BY id DESC LIMIT 1').get() as
    | { id: number; name: string; description: string; subnet_cidr: string; mode: string; nodes_json: string; links_json: string; updated_at: string }
    | undefined;
  const devices = db.prepare('SELECT hostname, ip_address, device_type, status FROM Devices').all() as Array<{
    hostname: string;
    ip_address: string;
    device_type: string;
    status: string;
  }>;

  if (!topo) {
    res.json({ topology: null });
    return;
  }

  const statusMap = new Map(devices.map((d) => [d.hostname, d.status]));
  const parsedNodes = JSON.parse(topo.nodes_json) as Array<Record<string, unknown>>;
  const syncedNodes = parsedNodes.map((n) => ({
    ...n,
    status: statusMap.get(String(n.id)) || n.status || 'online',
  }));

  res.json({
    topology: {
      ...topo,
      nodes: syncedNodes,
      links: JSON.parse(topo.links_json),
    },
  });
});

// ---------- MODULE 1: DEVICES & AUTHORIZED DISCOVERY ----------

app.get('/api/devices', requireAuth, (_req, res) => {
  const rows = db.prepare(`
    SELECT d.id, d.hostname, d.ip_address, d.mac_address, d.device_type, d.vendor, d.os_version,
           d.location, d.status, d.ssh_port, d.ssh_username, d.authorized, d.last_seen, d.created_at,
           (SELECT config_hash FROM Device_Configurations dc WHERE dc.device_id = d.id ORDER BY dc.version DESC LIMIT 1) AS current_hash,
           (SELECT config_hash FROM Device_Configurations dc WHERE dc.device_id = d.id AND dc.is_baseline = 1 ORDER BY dc.version DESC LIMIT 1) AS baseline_hash
    FROM Devices d ORDER BY d.id ASC
  `).all();
  res.json({ devices: rows });
});

app.post('/api/devices', requireAuth, requireCsrf, requireRole('admin', 'operator'), (req: AuthenticatedRequest, res) => {
  const { hostname, ip_address, mac_address, device_type, vendor, os_version, location, ssh_port, ssh_username, ssh_secret } = req.body ?? {};
  if (
    typeof hostname !== 'string' ||
    !hostname.trim() ||
    typeof ip_address !== 'string' ||
    !isValidIpv4(ip_address) ||
    !['Router', 'Switch', 'Firewall', 'Server'].includes(device_type)
  ) {
    res.status(400).json({ error: 'Valid hostname, IPv4 address, and device type are required.' });
    return;
  }

  const existing = db.prepare('SELECT id FROM Devices WHERE hostname = ? OR ip_address = ?').get(hostname.trim(), ip_address.trim());
  if (existing) {
    res.status(409).json({ error: 'A device with this hostname or IP address already exists.' });
    return;
  }

  const safeMac = typeof mac_address === 'string' && mac_address.trim() ? mac_address.trim() : '00:1B:44:AA:BB:01';
  const safeVendor = typeof vendor === 'string' && vendor.trim() ? vendor.trim() : 'Simulated IOS';
  const safeOs = typeof os_version === 'string' && os_version.trim() ? os_version.trim() : '1.0';
  const safeLoc = typeof location === 'string' && location.trim() ? location.trim() : 'Lab-Rack-1';
  const safePort = Number.isInteger(Number(ssh_port)) && Number(ssh_port) > 0 && Number(ssh_port) <= 65535 ? Number(ssh_port) : 22;
  const safeSshUser = typeof ssh_username === 'string' && ssh_username.trim() ? ssh_username.trim() : 'netops';
  const encSecret = encryptSecret(typeof ssh_secret === 'string' && ssh_secret ? ssh_secret : 'lab-ssh-credential');

  const resDev = db.prepare(`
    INSERT INTO Devices (hostname, ip_address, mac_address, device_type, vendor, os_version, location, status, ssh_port, ssh_username, ssh_secret_enc, snmp_community_enc, authorized)
    VALUES (?, ?, ?, ?, ?, ?, ?, 'online', ?, ?, ?, ?, 1)
  `).run(hostname.trim(), ip_address.trim(), safeMac, device_type, safeVendor, safeOs, safeLoc, safePort, safeSshUser, encSecret, encryptSecret('netguard-ro'));

  const devId = Number(resDev.lastInsertRowid);
  const initialCfg = `hostname ${hostname.trim()}\nip ssh version 2\n! Initial managed configuration\nend`;
  const cfgHash = sha256(initialCfg);

  db.prepare(`
    INSERT INTO Device_Configurations (device_id, config_text, config_hash, template_name, version, is_baseline, deployed_by, status)
    VALUES (?, ?, ?, 'Initial Onboarding', 1, 1, ?, 'active')
  `).run(devId, initialCfg, cfgHash, req.user!.username);

  db.prepare(`
    INSERT INTO Configuration_Backups (device_id, backup_label, config_text, config_hash, integrity_verified, backup_type, created_by)
    VALUES (?, 'Onboarding Baseline', ?, ?, 1, 'auto', ?)
  `).run(devId, initialCfg, cfgHash, req.user!.username);

  logAudit(req.user, 'ADD_DEVICE', `device:${hostname.trim()}`, `Added ${device_type} at ${ip_address.trim()}`, getClientIp(req));
  res.status(201).json({ id: devId, message: 'Device registered and baseline hashed.' });
});

app.patch('/api/devices/:id/status', requireAuth, requireCsrf, requireRole('admin', 'operator'), (req: AuthenticatedRequest, res) => {
  const id = Number(req.params.id);
  const { status } = req.body ?? {};
  if (!Number.isInteger(id) || !['online', 'offline', 'degraded'].includes(status)) {
    res.status(400).json({ error: 'Valid device ID and status (online/offline/degraded) required.' });
    return;
  }
  const dev = db.prepare('SELECT id, hostname, ip_address FROM Devices WHERE id = ?').get(id) as
    | { id: number; hostname: string; ip_address: string }
    | undefined;
  if (!dev) {
    res.status(404).json({ error: 'Device not found.' });
    return;
  }

  db.prepare("UPDATE Devices SET status = ?, last_seen = datetime('now') WHERE id = ?").run(status, id);
  if (status === 'offline') {
    db.prepare(`
      INSERT INTO Security_Alerts (device_id, title, description, category, severity, status, source_module)
      VALUES (?, ?, ?, 'Device Offline', 'Medium', 'Open', 'Device Monitor')
    `).run(id, `Device Unreachable (${dev.hostname})`, `${dev.hostname} (${dev.ip_address}) transitioned to offline state.`);
  }
  logAudit(req.user, 'UPDATE_DEVICE_STATUS', `device:${dev.hostname}`, `Set status to ${status}`, getClientIp(req));
  res.json({ ok: true });
});

app.delete('/api/devices/:id', requireAuth, requireCsrf, requireRole('admin'), (req: AuthenticatedRequest, res) => {
  const id = Number(req.params.id);
  const dev = db.prepare('SELECT hostname FROM Devices WHERE id = ?').get(id) as { hostname: string } | undefined;
  if (!dev) {
    res.status(404).json({ error: 'Device not found.' });
    return;
  }
  db.prepare('DELETE FROM Devices WHERE id = ?').run(id);
  logAudit(req.user, 'DELETE_DEVICE', `device:${dev.hostname}`, 'Removed device from managed inventory', getClientIp(req));
  res.json({ ok: true });
});

app.post('/api/discovery/scan', requireAuth, requireCsrf, requireRole('admin', 'operator'), (req: AuthenticatedRequest, res) => {
  const { subnetCidr, authorizedConfirm } = req.body ?? {};
  if (authorizedConfirm !== true) {
    res.status(400).json({ error: 'Explicit scan authorization confirmation is required before probing any subnet.' });
    return;
  }
  if (typeof subnetCidr !== 'string' || !subnetCidr.trim()) {
    res.status(400).json({ error: 'Target subnet CIDR is required.' });
    return;
  }

  const settingRow = db.prepare("SELECT setting_value FROM System_Settings WHERE setting_key = 'authorized_subnets'").get() as
    | { setting_value: string }
    | undefined;
  const allowlist = (settingRow?.setting_value || '').split(',').map((s) => s.trim()).filter(Boolean);
  const requestedSubnet = subnetCidr.trim();

  if (!allowlist.includes(requestedSubnet)) {
    logAudit(
      req.user,
      'UNAUTHORIZED_SCAN_BLOCKED',
      requestedSubnet,
      `Blocked scan against non-allowlisted subnet ${requestedSubnet}`,
      getClientIp(req),
      'DENIED'
    );
    res.status(403).json({
      error: `Subnet ${requestedSubnet} is not in the Authorized Subnets allowlist (${allowlist.join(', ')}). Update System Settings first if authorized.`,
    });
    return;
  }

  const candidates = getSimulatedSubnetCandidates(requestedSubnet);
  const discoveredResults: Array<{ hostname: string; ip_address: string; device_type: string; status: string; action: 'discovered' | 'updated' }> = [];

  for (const c of candidates) {
    const existing = db.prepare('SELECT id FROM Devices WHERE hostname = ? OR ip_address = ?').get(c.hostname, c.ip_address) as
      | { id: number }
      | undefined;

    if (existing) {
      db.prepare("UPDATE Devices SET status = ?, last_seen = datetime('now') WHERE id = ?").run(c.status, existing.id);
      discoveredResults.push({
        hostname: c.hostname,
        ip_address: c.ip_address,
        device_type: c.device_type,
        status: c.status,
        action: 'updated',
      });
    } else {
      const ins = db.prepare(`
        INSERT INTO Devices (hostname, ip_address, mac_address, device_type, vendor, os_version, location, status, ssh_port, ssh_username, ssh_secret_enc, snmp_community_enc, authorized)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, 22, 'netops', ?, ?, 1)
      `).run(c.hostname, c.ip_address, c.mac_address, c.device_type, c.vendor, c.os_version, c.location, c.status, encryptSecret('lab-ssh-credential'), encryptSecret('netguard-ro'));
      const newId = Number(ins.lastInsertRowid);
      const hash = sha256(c.config);
      db.prepare(`
        INSERT INTO Device_Configurations (device_id, config_text, config_hash, template_name, version, is_baseline, deployed_by, status)
        VALUES (?, ?, ?, 'Discovery Baseline', 1, 1, ?, 'active')
      `).run(newId, c.config, hash, req.user!.username);
      db.prepare(`
        INSERT INTO Configuration_Backups (device_id, backup_label, config_text, config_hash, integrity_verified, backup_type, created_by)
        VALUES (?, 'Initial Discovery Snapshot', ?, ?, 1, 'auto', ?)
      `).run(newId, c.config, hash, req.user!.username);

      if (c.status === 'offline') {
        db.prepare(`
          INSERT INTO Security_Alerts (device_id, title, description, category, severity, status, source_module)
          VALUES (?, ?, ?, 'Device Offline', 'Medium', 'Open', 'Network Discovery')
        `).run(newId, `Discovered Unreachable Device (${c.hostname})`, `Device at ${c.ip_address} did not respond to ICMP/SSH probe.`);
      }

      discoveredResults.push({
        hostname: c.hostname,
        ip_address: c.ip_address,
        device_type: c.device_type,
        status: c.status,
        action: 'discovered',
      });
    }
  }

  logAudit(
    req.user,
    'AUTHORIZED_DISCOVERY_SCAN',
    requestedSubnet,
    `Scanned ${requestedSubnet}: ${discoveredResults.length} devices verified (${discoveredResults.filter((r) => r.status === 'offline').length} offline)`,
    getClientIp(req)
  );

  res.json({
    subnet: requestedSubnet,
    mode: 'simulated-python',
    results: discoveredResults,
  });
});

// ---------- MODULE 2: AUTOMATED NETWORK CONFIGURATION ----------

app.get('/api/configs/templates', requireAuth, (_req, res) => {
  res.json({
    templates: CONFIG_TEMPLATES.map((t) => ({
      id: t.id,
      name: t.name,
      category: t.category,
      description: t.description,
      fields: t.fields,
    })),
  });
});

app.get('/api/configs/:deviceId', requireAuth, (req, res) => {
  const deviceId = Number(req.params.deviceId);
  const current = db.prepare(`
    SELECT * FROM Device_Configurations WHERE device_id = ? ORDER BY version DESC LIMIT 1
  `).get(deviceId);
  const baseline = db.prepare(`
    SELECT * FROM Device_Configurations WHERE device_id = ? AND is_baseline = 1 ORDER BY version DESC LIMIT 1
  `).get(deviceId);
  const history = db.prepare(`
    SELECT id, config_hash, template_name, version, is_baseline, deployed_by, deployed_at, status
    FROM Device_Configurations WHERE device_id = ? ORDER BY version DESC LIMIT 15
  `).all(deviceId);

  res.json({ current, baseline, history });
});

app.post('/api/configs/render', requireAuth, (req, res) => {
  const { templateId, params } = req.body ?? {};
  const tpl = CONFIG_TEMPLATES.find((t) => t.id === templateId);
  if (!tpl) {
    res.status(404).json({ error: 'Template not found.' });
    return;
  }
  const rendered = tpl.render((params && typeof params === 'object' ? params : {}) as Record<string, string>);
  const validation = validateConfigurationText(rendered);
  res.json({ rendered, validation });
});

app.post('/api/configs/validate', requireAuth, (req, res) => {
  const { configText } = req.body ?? {};
  if (typeof configText !== 'string') {
    res.status(400).json({ error: 'Configuration text required.' });
    return;
  }
  res.json({ validation: validateConfigurationText(configText) });
});

app.post('/api/configs/deploy', requireAuth, requireCsrf, requireRole('admin', 'operator'), (req: AuthenticatedRequest, res) => {
  const { deviceId, configText, templateName, setAsBaseline, confirmed } = req.body ?? {};
  if (confirmed !== true) {
    res.status(400).json({ error: 'Explicit authorization and deployment confirmation required.' });
    return;
  }
  const dev = db.prepare('SELECT id, hostname, ip_address, vendor, status FROM Devices WHERE id = ?').get(Number(deviceId)) as
    | { id: number; hostname: string; ip_address: string; vendor: string; status: string }
    | undefined;
  if (!dev) {
    res.status(404).json({ error: 'Target device not found.' });
    return;
  }
  if (dev.status === 'offline') {
    res.status(409).json({ error: `Device ${dev.hostname} is offline. Cannot deploy configuration over SSH.` });
    return;
  }
  if (typeof configText !== 'string' || !configText.trim()) {
    res.status(400).json({ error: 'Configuration content cannot be empty.' });
    return;
  }

  const validation = validateConfigurationText(configText);
  if (!validation.valid) {
    res.status(422).json({ error: 'Configuration failed security policy validation.', validation });
    return;
  }

  const currentCfg = db.prepare(`
    SELECT config_text, config_hash, version FROM Device_Configurations WHERE device_id = ? ORDER BY version DESC LIMIT 1
  `).get(dev.id) as { config_text: string; config_hash: string; version: number } | undefined;

  const oldText = currentCfg?.config_text || '';
  const oldHash = currentCfg?.config_hash || sha256('');
  const nextVersion = (currentCfg?.version || 0) + 1;
  const newHash = sha256(configText.trim());
  const tplLabel = typeof templateName === 'string' && templateName.trim() ? templateName.trim() : 'Custom CLI Block';

  // Automatic pre-change backup
  if (currentCfg) {
    db.prepare(`
      INSERT INTO Configuration_Backups (device_id, backup_label, config_text, config_hash, integrity_verified, backup_type, created_by)
      VALUES (?, ?, ?, ?, 1, 'pre-change', ?)
    `).run(dev.id, `Pre-Deploy v${currentCfg.version} (${tplLabel})`, oldText, oldHash, req.user!.username);
  }

  if (setAsBaseline) {
    db.prepare('UPDATE Device_Configurations SET is_baseline = 0 WHERE device_id = ?').run(dev.id);
  }
  db.prepare(`
    INSERT INTO Device_Configurations (device_id, config_text, config_hash, template_name, version, is_baseline, deployed_by, status)
    VALUES (?, ?, ?, ?, ?, ?, ?, 'active')
  `).run(dev.id, configText.trim(), newHash, tplLabel, nextVersion, setAsBaseline ? 1 : 0, req.user!.username);

  const diff = computeConfigDiff(oldText, configText.trim());
  db.prepare(`
    INSERT INTO Configuration_Changes (device_id, previous_hash, new_hash, previous_config, new_config, diff_summary, is_authorized, severity, resolved, resolved_by)
    VALUES (?, ?, ?, ?, ?, ?, 1, 'Low', 1, ?)
  `).run(dev.id, oldHash, newHash, oldText, configText.trim(), diff.summary, req.user!.username);

  const playbookLog = buildSimulatedAnsibleOutput({
    hostname: dev.hostname,
    ipAddress: dev.ip_address,
    vendor: dev.vendor,
    templateName: tplLabel,
    oldHash,
    newHash,
  });

  logAudit(
    req.user,
    'DEPLOY_CONFIGURATION',
    `device:${dev.hostname}`,
    `Deployed ${tplLabel} v${nextVersion} (${diff.summary})`,
    getClientIp(req)
  );

  res.json({
    ok: true,
    version: nextVersion,
    newHash,
    validation,
    playbookLog,
  });
});

// ---------- MODULE 3: BACKUP & RESTORATION ----------

app.get('/api/backups', requireAuth, (req, res) => {
  const deviceId = req.query.deviceId ? Number(req.query.deviceId) : null;
  const sql = deviceId
    ? `SELECT b.*, d.hostname, d.ip_address FROM Configuration_Backups b JOIN Devices d ON d.id = b.device_id WHERE b.device_id = ? ORDER BY b.id DESC`
    : `SELECT b.*, d.hostname, d.ip_address FROM Configuration_Backups b JOIN Devices d ON d.id = b.device_id ORDER BY b.id DESC`;
  const backups = deviceId ? db.prepare(sql).all(deviceId) : db.prepare(sql).all();
  res.json({ backups });
});

app.post('/api/backups', requireAuth, requireCsrf, requireRole('admin', 'operator'), (req: AuthenticatedRequest, res) => {
  const { deviceId, label } = req.body ?? {};
  const dev = db.prepare('SELECT id, hostname FROM Devices WHERE id = ?').get(Number(deviceId)) as { id: number; hostname: string } | undefined;
  if (!dev) {
    res.status(404).json({ error: 'Device not found.' });
    return;
  }
  const current = db.prepare('SELECT config_text, config_hash FROM Device_Configurations WHERE device_id = ? ORDER BY version DESC LIMIT 1').get(dev.id) as
    | { config_text: string; config_hash: string }
    | undefined;
  if (!current) {
    res.status(404).json({ error: 'No active configuration found for device.' });
    return;
  }

  const safeLabel = typeof label === 'string' && label.trim() ? label.trim() : `Manual Snapshot (${new Date().toISOString().slice(0, 16)})`;
  const computedHash = sha256(current.config_text);
  const ins = db.prepare(`
    INSERT INTO Configuration_Backups (device_id, backup_label, config_text, config_hash, integrity_verified, backup_type, created_by)
    VALUES (?, ?, ?, ?, 1, 'manual', ?)
  `).run(dev.id, safeLabel, current.config_text, computedHash, req.user!.username);

  logAudit(req.user, 'CREATE_BACKUP', `device:${dev.hostname}`, `Created manual backup "${safeLabel}"`, getClientIp(req));
  res.status(201).json({ id: Number(ins.lastInsertRowid), configHash: computedHash });
});

app.post('/api/backups/:id/verify', requireAuth, requireCsrf, (req: AuthenticatedRequest, res) => {
  const id = Number(req.params.id);
  const backup = db.prepare('SELECT * FROM Configuration_Backups WHERE id = ?').get(id) as
    | { id: number; device_id: number; backup_label: string; config_text: string; config_hash: string }
    | undefined;
  if (!backup) {
    res.status(404).json({ error: 'Backup record not found.' });
    return;
  }
  const recomputed = sha256(backup.config_text);
  const valid = recomputed === backup.config_hash;
  db.prepare('UPDATE Configuration_Backups SET integrity_verified = ? WHERE id = ?').run(valid ? 1 : 0, id);
  logAudit(req.user, 'VERIFY_BACKUP_INTEGRITY', `backup:${backup.id}`, `Integrity ${valid ? 'VERIFIED' : 'MISMATCH'}`, getClientIp(req), valid ? 'SUCCESS' : 'FAILURE');
  res.json({ valid, storedHash: backup.config_hash, recomputedHash: recomputed });
});

app.post('/api/backups/:id/restore', requireAuth, requireCsrf, requireRole('admin', 'operator'), (req: AuthenticatedRequest, res) => {
  const { confirmed } = req.body ?? {};
  if (confirmed !== true) {
    res.status(400).json({ error: 'Explicit confirmation required to restore configuration.' });
    return;
  }
  const id = Number(req.params.id);
  const backup = db.prepare(`
    SELECT b.*, d.hostname FROM Configuration_Backups b JOIN Devices d ON d.id = b.device_id WHERE b.id = ?
  `).get(id) as { id: number; device_id: number; hostname: string; backup_label: string; config_text: string; config_hash: string } | undefined;

  if (!backup) {
    res.status(404).json({ error: 'Backup not found.' });
    return;
  }
  if (sha256(backup.config_text) !== backup.config_hash) {
    res.status(409).json({ error: 'Backup SHA-256 verification failed! Refusing to restore corrupted snapshot.' });
    return;
  }

  const current = db.prepare('SELECT config_text, config_hash, version FROM Device_Configurations WHERE device_id = ? ORDER BY version DESC LIMIT 1').get(backup.device_id) as
    | { config_text: string; config_hash: string; version: number }
    | undefined;

  if (current) {
    db.prepare(`
      INSERT INTO Configuration_Backups (device_id, backup_label, config_text, config_hash, integrity_verified, backup_type, created_by)
      VALUES (?, ?, ?, ?, 1, 'pre-change', ?)
    `).run(backup.device_id, `Pre-Restore Snapshot v${current.version}`, current.config_text, current.config_hash, req.user!.username);
  }

  const nextVersion = (current?.version || 0) + 1;
  db.prepare(`
    INSERT INTO Device_Configurations (device_id, config_text, config_hash, template_name, version, is_baseline, deployed_by, status)
    VALUES (?, ?, ?, ?, ?, 0, ?, 'active')
  `).run(backup.device_id, backup.config_text, backup.config_hash, `Restored: ${backup.backup_label}`, nextVersion, req.user!.username);

  const diff = computeConfigDiff(current?.config_text || '', backup.config_text);
  db.prepare(`
    INSERT INTO Configuration_Changes (device_id, previous_hash, new_hash, previous_config, new_config, diff_summary, is_authorized, severity, resolved, resolved_by)
    VALUES (?, ?, ?, ?, ?, ?, 1, 'Medium', 1, ?)
  `).run(backup.device_id, current?.config_hash || '', backup.config_hash, current?.config_text || '', backup.config_text, `Restored backup: ${diff.summary}`, req.user!.username);

  logAudit(req.user, 'RESTORE_BACKUP', `device:${backup.hostname}`, `Restored backup "${backup.backup_label}" as v${nextVersion}`, getClientIp(req));
  res.json({ ok: true, restoredVersion: nextVersion });
});

app.get('/api/backups/compare', requireAuth, (req, res) => {
  const leftId = Number(req.query.leftId);
  const rightId = Number(req.query.rightId);
  const left = db.prepare('SELECT id, backup_label, config_text, config_hash, created_at FROM Configuration_Backups WHERE id = ?').get(leftId) as
    | { id: number; backup_label: string; config_text: string; config_hash: string; created_at: string }
    | undefined;
  const right = db.prepare('SELECT id, backup_label, config_text, config_hash, created_at FROM Configuration_Backups WHERE id = ?').get(rightId) as
    | { id: number; backup_label: string; config_text: string; config_hash: string; created_at: string }
    | undefined;
  if (!left || !right) {
    res.status(404).json({ error: 'Select two valid backups to compare.' });
    return;
  }
  const diff = computeConfigDiff(left.config_text, right.config_text);
  res.json({ left, right, diff });
});

// ---------- MODULE 4: CONFIGURATION CHANGE & DRIFT DETECTION ----------

app.get('/api/changes', requireAuth, (_req, res) => {
  const changes = db.prepare(`
    SELECT c.*, d.hostname, d.ip_address
    FROM Configuration_Changes c JOIN Devices d ON d.id = c.device_id
    ORDER BY c.id DESC
  `).all();
  res.json({ changes });
});

app.post('/api/changes/scan', requireAuth, requireCsrf, (req: AuthenticatedRequest, res) => {
  const devices = db.prepare('SELECT id, hostname FROM Devices').all() as Array<{ id: number; hostname: string }>;
  const detected: Array<{ hostname: string; baselineHash: string; currentHash: string; status: string }> = [];

  for (const dev of devices) {
    const baseline = db.prepare(`
      SELECT config_text, config_hash FROM Device_Configurations WHERE device_id = ? AND is_baseline = 1 ORDER BY version DESC LIMIT 1
    `).get(dev.id) as { config_text: string; config_hash: string } | undefined;
    const current = db.prepare(`
      SELECT config_text, config_hash FROM Device_Configurations WHERE device_id = ? ORDER BY version DESC LIMIT 1
    `).get(dev.id) as { config_text: string; config_hash: string } | undefined;

    if (!baseline || !current) continue;

    if (baseline.config_hash !== current.config_hash) {
      const existingUnresolved = db.prepare(`
        SELECT id FROM Configuration_Changes WHERE device_id = ? AND new_hash = ? AND is_authorized = 0 AND resolved = 0
      `).get(dev.id, current.config_hash);

      if (!existingUnresolved) {
        const diff = computeConfigDiff(baseline.config_text, current.config_text);
        db.prepare(`
          INSERT INTO Configuration_Changes (device_id, previous_hash, new_hash, previous_config, new_config, diff_summary, is_authorized, severity)
          VALUES (?, ?, ?, ?, ?, ?, 0, 'Critical')
        `).run(dev.id, baseline.config_hash, current.config_hash, baseline.config_text, current.config_text, diff.summary);

        db.prepare(`
          INSERT INTO Security_Alerts (device_id, title, description, category, severity, status, source_module)
          VALUES (?, ?, ?, 'Config Drift', 'Critical', 'Open', 'SHA-256 Integrity Engine')
        `).run(dev.id, `Unauthorized Configuration Drift on ${dev.hostname}`, `SHA-256 mismatch detected (${diff.summary}). Baseline ${baseline.config_hash.slice(0, 12)} != Current ${current.config_hash.slice(0, 12)}.`);
      }
      detected.push({ hostname: dev.hostname, baselineHash: baseline.config_hash, currentHash: current.config_hash, status: 'DRIFT_DETECTED' });
    } else {
      detected.push({ hostname: dev.hostname, baselineHash: baseline.config_hash, currentHash: current.config_hash, status: 'COMPLIANT' });
    }
  }

  logAudit(
    req.user,
    'INTEGRITY_SCAN',
    'All Devices',
    `Checked ${detected.length} devices; ${detected.filter((d) => d.status === 'DRIFT_DETECTED').length} drift(s) found`,
    getClientIp(req)
  );
  res.json({ results: detected });
});

app.post('/api/changes/simulate-drift', requireAuth, requireCsrf, requireRole('admin', 'operator'), (req: AuthenticatedRequest, res) => {
  const { deviceId, confirmed } = req.body ?? {};
  if (confirmed !== true) {
    res.status(400).json({ error: 'Explicit confirmation required to inject simulated drift for testing.' });
    return;
  }
  const dev = db.prepare('SELECT id, hostname FROM Devices WHERE id = ?').get(Number(deviceId)) as { id: number; hostname: string } | undefined;
  if (!dev) {
    res.status(404).json({ error: 'Device not found.' });
    return;
  }
  const current = db.prepare('SELECT config_text, config_hash, version FROM Device_Configurations WHERE device_id = ? ORDER BY version DESC LIMIT 1').get(dev.id) as
    | { config_text: string; config_hash: string; version: number }
    | undefined;
  const baseline = db.prepare('SELECT config_text, config_hash FROM Device_Configurations WHERE device_id = ? AND is_baseline = 1 ORDER BY version DESC LIMIT 1').get(dev.id) as
    | { config_text: string; config_hash: string }
    | undefined;

  if (!current) {
    res.status(404).json({ error: 'Device has no running configuration.' });
    return;
  }

  const tamperedLines = current.config_text
    .replace(/\nend$/, '')
    .concat('\n! [OUT-OF-BAND UNAUTHORIZED MODIFICATION]\nline vty 0 4\n transport input telnet ssh\nip http server\nend');
  const newHash = sha256(tamperedLines);
  const nextVer = current.version + 1;

  db.prepare(`
    INSERT INTO Device_Configurations (device_id, config_text, config_hash, template_name, version, is_baseline, deployed_by, status)
    VALUES (?, ?, ?, 'Out-of-Band CLI Edit', ?, 0, 'unknown-console', 'drifted')
  `).run(dev.id, tamperedLines, newHash, nextVer);

  const baseText = baseline?.config_text || current.config_text;
  const baseHash = baseline?.config_hash || current.config_hash;
  const diff = computeConfigDiff(baseText, tamperedLines);

  const chgRes = db.prepare(`
    INSERT INTO Configuration_Changes (device_id, previous_hash, new_hash, previous_config, new_config, diff_summary, is_authorized, severity)
    VALUES (?, ?, ?, ?, ?, ?, 0, 'Critical')
  `).run(dev.id, baseHash, newHash, baseText, tamperedLines, diff.summary);

  db.prepare(`
    INSERT INTO Security_Alerts (device_id, title, description, category, severity, status, source_module)
    VALUES (?, ?, ?, 'Config Drift', 'Critical', 'Open', 'SHA-256 Integrity Engine')
  `).run(dev.id, `Unauthorized Config Modification Detected (${dev.hostname})`, `Out-of-band Telnet & HTTP server directives detected (${diff.summary}).`);

  logAudit(req.user, 'SIMULATE_DRIFT', `device:${dev.hostname}`, `Simulated unauthorized CLI drift (${diff.summary})`, getClientIp(req));
  res.json({ ok: true, changeId: Number(chgRes.lastInsertRowid), diff });
});

app.post('/api/changes/:id/resolve', requireAuth, requireCsrf, requireRole('admin', 'operator'), (req: AuthenticatedRequest, res) => {
  const id = Number(req.params.id);
  const { resolution } = req.body ?? {};
  if (!['approve', 'revert'].includes(resolution)) {
    res.status(400).json({ error: 'Resolution must be "approve" or "revert".' });
    return;
  }

  const chg = db.prepare(`
    SELECT c.*, d.hostname FROM Configuration_Changes c JOIN Devices d ON d.id = c.device_id WHERE c.id = ?
  `).get(id) as
    | { id: number; device_id: number; hostname: string; previous_config: string; previous_hash: string; new_config: string; new_hash: string }
    | undefined;
  if (!chg) {
    res.status(404).json({ error: 'Change record not found.' });
    return;
  }

  if (resolution === 'approve') {
    db.prepare('UPDATE Device_Configurations SET is_baseline = 0 WHERE device_id = ?').run(chg.device_id);
    db.prepare(`
      UPDATE Device_Configurations SET is_baseline = 1, status = 'active'
      WHERE device_id = ? AND config_hash = ?
    `).run(chg.device_id, chg.new_hash);
    db.prepare('UPDATE Configuration_Changes SET is_authorized = 1, resolved = 1, resolved_by = ? WHERE id = ?').run(req.user!.username, id);
    logAudit(req.user, 'APPROVE_CONFIG_DRIFT', `device:${chg.hostname}`, 'Approved configuration change as new SHA-256 baseline', getClientIp(req));
  } else {
    const latest = db.prepare('SELECT version FROM Device_Configurations WHERE device_id = ? ORDER BY version DESC LIMIT 1').get(chg.device_id) as { version: number };
    const nextVer = (latest?.version || 1) + 1;
    db.prepare(`
      INSERT INTO Device_Configurations (device_id, config_text, config_hash, template_name, version, is_baseline, deployed_by, status)
      VALUES (?, ?, ?, 'Baseline Drift Revert', ?, 1, ?, 'active')
    `).run(chg.device_id, chg.previous_config, chg.previous_hash, nextVer, req.user!.username);
    db.prepare('UPDATE Configuration_Changes SET resolved = 1, resolved_by = ? WHERE id = ?').run(req.user!.username, id);
    logAudit(req.user, 'REVERT_CONFIG_DRIFT', `device:${chg.hostname}`, `Reverted unauthorized drift back to baseline v${nextVer}`, getClientIp(req));
  }

  res.json({ ok: true });
});

// ---------- MODULE 5: FIREWALL SECURITY AUDITING ----------

app.get('/api/firewall/rules', requireAuth, (req, res) => {
  const deviceId = req.query.deviceId ? Number(req.query.deviceId) : null;
  const rules = (deviceId
    ? db.prepare(`SELECT f.*, d.hostname FROM Firewall_Rules f JOIN Devices d ON d.id = f.device_id WHERE f.device_id = ? ORDER BY f.rule_order ASC`).all(deviceId)
    : db.prepare(`SELECT f.*, d.hostname FROM Firewall_Rules f JOIN Devices d ON d.id = f.device_id ORDER BY f.rule_order ASC`).all()) as unknown as Array<
    FirewallRuleRow & { hostname: string; audit_status: string; audit_findings: string; last_audited_at: string }
  >;

  const auditSummary = auditFirewallRules(rules);
  res.json({
    rules,
    findings: auditSummary.findings,
    complianceScore: auditSummary.complianceScore,
  });
});

app.post('/api/firewall/rules', requireAuth, requireCsrf, requireRole('admin', 'operator'), (req: AuthenticatedRequest, res) => {
  const { deviceId, ruleOrder, ruleName, action, direction, protocol, sourceCidr, destinationCidr, destinationPort, description } = req.body ?? {};
  const dev = db.prepare('SELECT id, hostname FROM Devices WHERE id = ?').get(Number(deviceId)) as { id: number; hostname: string } | undefined;
  if (!dev || typeof ruleName !== 'string' || !ruleName.trim() || !['ALLOW', 'DENY'].includes(action) || !['INBOUND', 'OUTBOUND'].includes(direction)) {
    res.status(400).json({ error: 'Valid firewall device, rule name, action, and direction are required.' });
    return;
  }

  const ins = db.prepare(`
    INSERT INTO Firewall_Rules (device_id, rule_order, rule_name, action, direction, protocol, source_cidr, destination_cidr, destination_port, description, enabled)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1)
  `).run(
    dev.id,
    Number(ruleOrder) || 100,
    ruleName.trim(),
    action,
    direction,
    String(protocol || 'TCP').toUpperCase(),
    String(sourceCidr || '0.0.0.0/0').trim(),
    String(destinationCidr || '0.0.0.0/0').trim(),
    String(destinationPort || 'any').trim(),
    String(description || '').trim()
  );

  logAudit(req.user, 'ADD_FIREWALL_RULE', `device:${dev.hostname}`, `Added test rule ${ruleName.trim()} (${action} ${protocol} ${destinationPort})`, getClientIp(req));
  res.status(201).json({ id: Number(ins.lastInsertRowid) });
});

app.delete('/api/firewall/rules/:id', requireAuth, requireCsrf, requireRole('admin', 'operator'), (req: AuthenticatedRequest, res) => {
  const id = Number(req.params.id);
  const rule = db.prepare('SELECT rule_name FROM Firewall_Rules WHERE id = ?').get(id) as { rule_name: string } | undefined;
  if (!rule) {
    res.status(404).json({ error: 'Rule not found.' });
    return;
  }
  db.prepare('DELETE FROM Firewall_Rules WHERE id = ?').run(id);
  logAudit(req.user, 'DELETE_FIREWALL_RULE', `rule:${rule.rule_name}`, 'Removed firewall test rule', getClientIp(req));
  res.json({ ok: true });
});

app.post('/api/firewall/audit', requireAuth, requireCsrf, (req: AuthenticatedRequest, res) => {
  const deviceId = req.body?.deviceId ? Number(req.body.deviceId) : null;
  const rules = (deviceId
    ? db.prepare('SELECT * FROM Firewall_Rules WHERE device_id = ? ORDER BY rule_order ASC').all(deviceId)
    : db.prepare('SELECT * FROM Firewall_Rules ORDER BY rule_order ASC').all()) as unknown as FirewallRuleRow[];

  const auditResult = auditFirewallRules(rules);
  const updateRule = db.prepare(`
    UPDATE Firewall_Rules SET audit_status = ?, audit_findings = ?, last_audited_at = datetime('now') WHERE id = ?
  `);

  for (const [ruleId, info] of auditResult.ruleStatusMap.entries()) {
    updateRule.run(info.status, info.notes.join(' | '), ruleId);
  }

  // Generate alerts for Critical/High findings without spamming duplicates
  const existingAlertTitles = new Set(
    (db.prepare("SELECT title FROM Security_Alerts WHERE category = 'Firewall Audit' AND status != 'Resolved'").all() as Array<{ title: string }>).map((a) => a.title)
  );
  for (const f of auditResult.findings) {
    if (f.severity === 'Critical' || f.severity === 'High') {
      const title = `${f.category}: ${f.ruleName}`;
      if (!existingAlertTitles.has(title)) {
        db.prepare(`
          INSERT INTO Security_Alerts (device_id, title, description, category, severity, status, source_module)
          VALUES (?, ?, ?, 'Firewall Audit', ?, 'Open', 'Firewall Auditing Engine')
        `).run(deviceId, title, `${f.issue} Recommendation: ${f.recommendation}`, f.severity);
        existingAlertTitles.add(title);
      }
    }
  }

  logAudit(
    req.user,
    'RUN_FIREWALL_AUDIT',
    deviceId ? `device:${deviceId}` : 'All Firewalls',
    `Completed audit: ${auditResult.findings.length} finding(s), compliance score ${auditResult.complianceScore}/100`,
    getClientIp(req)
  );

  res.json({
    findings: auditResult.findings,
    complianceScore: auditResult.complianceScore,
  });
});

// ---------- MODULE 6: NETWORK TRAFFIC MONITORING ----------

app.get('/api/traffic', requireAuth, (_req, res) => {
  const flows = db.prepare('SELECT * FROM Network_Traffic ORDER BY id DESC LIMIT 100').all();
  const stats = db.prepare(`
    SELECT
      COUNT(*) AS total_flows,
      COALESCE(SUM(packet_count), 0) AS total_packets,
      COALESCE(SUM(packet_size * packet_count), 0) AS total_bytes,
      COALESCE(SUM(CASE WHEN anomaly_flag = 1 THEN 1 ELSE 0 END), 0) AS anomaly_flows
    FROM Network_Traffic
  `).get();
  const byProtocol = db.prepare(`
    SELECT protocol, COUNT(*) AS flows, SUM(packet_count) AS packets
    FROM Network_Traffic GROUP BY protocol ORDER BY packets DESC
  `).all();
  res.json({ flows, stats, byProtocol });
});

app.post('/api/traffic/simulate', requireAuth, requireCsrf, requireRole('admin', 'operator'), (req: AuthenticatedRequest, res) => {
  const scenario = req.body?.scenario;
  if (!['normal', 'port_scan', 'syn_flood', 'ssh_bruteforce', 'c2_beacon'].includes(scenario)) {
    res.status(400).json({ error: 'Invalid traffic simulation scenario.' });
    return;
  }

  const thresholdRow = db.prepare("SELECT setting_value FROM System_Settings WHERE setting_key = 'traffic_volume_threshold'").get() as
    | { setting_value: string }
    | undefined;
  const threshold = Number(thresholdRow?.setting_value) || 500;

  const packets = generateSimulatedTrafficScenario(scenario);
  const analyzed = analyzeTrafficBatch(packets, threshold);

  const insert = db.prepare(`
    INSERT INTO Network_Traffic (src_ip, dst_ip, src_port, dst_port, protocol, packet_size, packet_count, flags, anomaly_flag, anomaly_reason)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `);

  let anomalyCount = 0;
  for (const pkt of analyzed) {
    insert.run(pkt.src_ip, pkt.dst_ip, pkt.src_port, pkt.dst_port, pkt.protocol, pkt.packet_size, pkt.packet_count, pkt.flags, pkt.anomaly_flag, pkt.anomaly_reason);
    if (pkt.anomaly_flag === 1) anomalyCount++;
  }

  if (anomalyCount > 0) {
    const firstAnomaly = analyzed.find((a) => a.anomaly_flag === 1)!;
    const severity = scenario === 'syn_flood' || scenario === 'c2_beacon' ? 'Critical' : 'High';
    db.prepare(`
      INSERT INTO Security_Alerts (device_id, title, description, category, severity, status, source_module)
      VALUES (NULL, ?, ?, 'Traffic Anomaly', ?, 'Open', 'Network Traffic Monitor')
    `).run(
      `Suspicious Traffic Detected (${scenario.replace('_', ' ').toUpperCase()})`,
      `${anomalyCount} anomalous flow(s) detected from ${firstAnomaly.src_ip}: ${firstAnomaly.anomaly_reason}`,
      severity
    );
  }

  logAudit(req.user, 'SIMULATE_TRAFFIC', `scenario:${scenario}`, `Generated ${analyzed.length} flows (${anomalyCount} anomalies)`, getClientIp(req));
  res.json({ inserted: analyzed.length, anomalies: anomalyCount });
});

app.post('/api/traffic/import', requireAuth, requireCsrf, requireRole('admin', 'operator'), (req: AuthenticatedRequest, res) => {
  const { csvData } = req.body ?? {};
  if (typeof csvData !== 'string' || !csvData.trim()) {
    res.status(400).json({ error: 'Traffic CSV lines are required.' });
    return;
  }

  const lines = csvData.trim().split(/\r?\n/).filter(Boolean);
  const parsed: TrafficPacketInput[] = [];
  for (const line of lines) {
    if (line.toLowerCase().startsWith('src_ip')) continue;
    const cols = line.split(',').map((c) => c.trim());
    if (cols.length < 7) continue;
    if (!isValidIpv4(cols[0]) || !isValidIpv4(cols[1])) continue;
    parsed.push({
      src_ip: cols[0],
      dst_ip: cols[1],
      src_port: Math.max(0, Number(cols[2]) || 0),
      dst_port: Math.max(0, Number(cols[3]) || 0),
      protocol: (cols[4] || 'TCP').toUpperCase().slice(0, 12),
      packet_size: Math.max(1, Number(cols[5]) || 64),
      packet_count: Math.max(1, Number(cols[6]) || 1),
      flags: (cols[7] || 'ACK').toUpperCase().slice(0, 24),
    });
  }

  if (parsed.length === 0) {
    res.status(400).json({ error: 'No valid traffic rows parsed. Format: src_ip,dst_ip,src_port,dst_port,protocol,packet_size,packet_count,flags' });
    return;
  }

  const thresholdRow = db.prepare("SELECT setting_value FROM System_Settings WHERE setting_key = 'traffic_volume_threshold'").get() as
    | { setting_value: string }
    | undefined;
  const analyzed = analyzeTrafficBatch(parsed, Number(thresholdRow?.setting_value) || 500);
  const insert = db.prepare(`
    INSERT INTO Network_Traffic (src_ip, dst_ip, src_port, dst_port, protocol, packet_size, packet_count, flags, anomaly_flag, anomaly_reason)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `);
  let anomalies = 0;
  for (const p of analyzed) {
    insert.run(p.src_ip, p.dst_ip, p.src_port, p.dst_port, p.protocol, p.packet_size, p.packet_count, p.flags, p.anomaly_flag, p.anomaly_reason);
    if (p.anomaly_flag === 1) anomalies++;
  }

  logAudit(req.user, 'IMPORT_TRAFFIC_SAMPLE', 'Network Traffic', `Imported ${analyzed.length} flows (${anomalies} anomalies)`, getClientIp(req));
  res.json({ imported: analyzed.length, anomalies });
});

// ---------- MODULE 7: SECURITY ALERTS ----------

app.get('/api/alerts', requireAuth, (_req, res) => {
  const alerts = db.prepare(`
    SELECT a.*, COALESCE(d.hostname, 'Global') AS hostname
    FROM Security_Alerts a LEFT JOIN Devices d ON d.id = a.device_id
    ORDER BY
      CASE a.status WHEN 'Open' THEN 0 WHEN 'Acknowledged' THEN 1 ELSE 2 END,
      CASE a.severity WHEN 'Critical' THEN 0 WHEN 'High' THEN 1 WHEN 'Medium' THEN 2 ELSE 3 END,
      a.id DESC
  `).all();
  res.json({ alerts });
});

app.patch('/api/alerts/:id', requireAuth, requireCsrf, requireRole('admin', 'operator'), (req: AuthenticatedRequest, res) => {
  const id = Number(req.params.id);
  const { status } = req.body ?? {};
  if (!['Acknowledged', 'Resolved', 'Open'].includes(status)) {
    res.status(400).json({ error: 'Invalid alert status.' });
    return;
  }
  const existing = db.prepare('SELECT id, title FROM Security_Alerts WHERE id = ?').get(id) as { id: number; title: string } | undefined;
  if (!existing) {
    res.status(404).json({ error: 'Alert not found.' });
    return;
  }

  if (status === 'Acknowledged') {
    db.prepare("UPDATE Security_Alerts SET status = 'Acknowledged', acknowledged_by = ?, acknowledged_at = datetime('now') WHERE id = ?").run(req.user!.username, id);
  } else if (status === 'Resolved') {
    db.prepare("UPDATE Security_Alerts SET status = 'Resolved', resolved_by = ?, resolved_at = datetime('now') WHERE id = ?").run(req.user!.username, id);
  } else {
    db.prepare("UPDATE Security_Alerts SET status = 'Open' WHERE id = ?").run(id);
  }

  logAudit(req.user, 'UPDATE_ALERT', `alert:${id}`, `Updated "${existing.title}" to ${status}`, getClientIp(req));
  res.json({ ok: true });
});

// ---------- MODULE 9: REPORTS & EXPORTS ----------

app.get('/api/reports/export', requireAuth, async (req: AuthenticatedRequest, res) => {
  const format = String(req.query.format || 'csv').toLowerCase();
  const section = String(req.query.section || 'full').toLowerCase();
  const validSections = ['full', 'devices', 'changes', 'firewall', 'alerts', 'traffic'];
  if (!validSections.includes(section)) {
    res.status(400).json({ error: 'Invalid report section.' });
    return;
  }

  if (format === 'pdf') {
    const pdfBuf = await generateSecurityReportPdf(db, section, req.user!.username);
    logAudit(req.user, 'EXPORT_REPORT_PDF', `report:${section}`, `Generated PDF security report (${section})`, getClientIp(req));
    res.setHeader('Content-Type', 'application/pdf');
    res.setHeader('Content-Disposition', `attachment; filename="netguard_${section}_report.pdf"`);
    res.send(pdfBuf);
    return;
  }

  const csvTarget = section === 'full' ? 'devices' : section;
  const csv = buildCsvReport(db, csvTarget);
  logAudit(req.user, 'EXPORT_REPORT_CSV', `report:${csvTarget}`, `Exported CSV report (${csvTarget})`, getClientIp(req));
  res.setHeader('Content-Type', 'text/csv; charset=utf-8');
  res.setHeader('Content-Disposition', `attachment; filename="${csv.filename}"`);
  res.send(csv.content);
});

// ---------- SYSTEM SETTINGS, RBAC USERS & AUDIT LOGS ----------

app.get('/api/settings', requireAuth, (_req, res) => {
  const rows = db.prepare('SELECT setting_key, setting_value, updated_at FROM System_Settings').all() as Array<{
    setting_key: string;
    setting_value: string;
    updated_at: string;
  }>;
  const settings: Record<string, string> = {};
  for (const r of rows) {
    settings[r.setting_key] = r.setting_value;
  }
  res.json({ settings });
});

app.put('/api/settings', requireAuth, requireCsrf, requireRole('admin'), (req: AuthenticatedRequest, res) => {
  const updates = req.body?.settings;
  if (!updates || typeof updates !== 'object') {
    res.status(400).json({ error: 'Settings object required.' });
    return;
  }
  const allowedKeys = new Set([
    'authorized_subnets',
    'simulation_mode',
    'integrity_check_interval_min',
    'traffic_volume_threshold',
    'require_explicit_change_confirm',
  ]);

  const upsert = db.prepare(`
    INSERT INTO System_Settings (setting_key, setting_value, updated_at)
    VALUES (?, ?, datetime('now'))
    ON CONFLICT(setting_key) DO UPDATE SET setting_value = excluded.setting_value, updated_at = datetime('now')
  `);

  for (const [key, val] of Object.entries(updates)) {
    if (allowedKeys.has(key) && typeof val === 'string') {
      upsert.run(key, val.trim());
    }
  }

  logAudit(req.user, 'UPDATE_SETTINGS', 'System_Settings', 'Updated system security and automation settings', getClientIp(req));
  res.json({ ok: true });
});

app.get('/api/users', requireAuth, requireRole('admin'), (_req, res) => {
  const users = db.prepare(`
    SELECT id, username, email, role, full_name, is_active, created_at, last_login
    FROM Users ORDER BY id ASC
  `).all();
  res.json({ users });
});

app.patch('/api/users/:id/role', requireAuth, requireCsrf, requireRole('admin'), (req: AuthenticatedRequest, res) => {
  const targetId = Number(req.params.id);
  const { role, is_active } = req.body ?? {};
  if (role && !['admin', 'operator', 'auditor'].includes(role)) {
    res.status(400).json({ error: 'Invalid role.' });
    return;
  }
  if (targetId === req.user!.userId && is_active === 0) {
    res.status(400).json({ error: 'Administrators cannot deactivate their own active session.' });
    return;
  }
  if (role) {
    db.prepare('UPDATE Users SET role = ? WHERE id = ?').run(role, targetId);
  }
  if (typeof is_active === 'number' && (is_active === 0 || is_active === 1)) {
    db.prepare('UPDATE Users SET is_active = ? WHERE id = ?').run(is_active, targetId);
  }
  logAudit(req.user, 'UPDATE_USER_RBAC', `user_id:${targetId}`, `Updated role=${role ?? 'unchanged'} active=${is_active ?? 'unchanged'}`, getClientIp(req));
  res.json({ ok: true });
});

app.get('/api/audit-logs', requireAuth, (req, res) => {
  const limit = Math.min(200, Math.max(10, Number(req.query.limit) || 80));
  const logs = db.prepare('SELECT * FROM Audit_Logs ORDER BY id DESC LIMIT ?').all(limit);
  res.json({ logs });
});

// ---------- MONGODB STORAGE STATUS & MANUAL SYNC ----------

app.get('/api/database/status', requireAuth, (_req, res) => {
  res.json({
    primaryStore: 'SQLite (data/netguard.db)',
    mongo: getMongoStatus(),
  });
});

app.post('/api/database/sync-mongo', requireAuth, requireCsrf, requireRole('admin'), async (req: AuthenticatedRequest, res) => {
  try {
    await initMongoConnection(db);
    const status = getMongoStatus();
    if (!status.connected) {
      res.status(400).json({
        error: status.lastError || 'MONGODB_URI is not configured. Add MONGODB_URI in Settings -> Secrets.',
        mongo: status,
      });
      return;
    }
    const counts = await syncAllCollectionsToMongo(db);
    logAudit(req.user, 'SYNC_MONGODB', `mongodb:${status.databaseName}`, `Synced ${Object.keys(counts).length} collections to MongoDB`, getClientIp(req));
    res.json({ ok: true, mongo: getMongoStatus(), counts });
  } catch (err) {
    res.status(500).json({ error: err instanceof Error ? err.message : 'MongoDB sync failed.' });
  }
});

// ---------- PYTHON PORTFOLIO ARCHIVE VIEWER ----------

app.get('/api/portfolio/files', requireAuth, (_req, res) => {
  const pyRoot = path.resolve(process.cwd(), 'python_project');
  if (!fs.existsSync(pyRoot)) {
    res.json({ files: [] });
    return;
  }
  const files: Array<{ path: string; size: number }> = [];
  function walk(dir: string): void {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      if (entry.name === '__pycache__' || entry.name === '.git' || entry.name === 'instance') continue;
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        walk(full);
      } else {
        files.push({
          path: path.relative(pyRoot, full).replace(/\\/g, '/'),
          size: fs.statSync(full).size,
        });
      }
    }
  }
  walk(pyRoot);
  res.json({ files });
});

app.get('/api/portfolio/file-content', requireAuth, (req, res) => {
  const relPath = String(req.query.path || '');
  const pyRoot = path.resolve(process.cwd(), 'python_project');
  const resolved = path.resolve(pyRoot, relPath);
  if (!resolved.startsWith(pyRoot + path.sep) || !fs.existsSync(resolved) || fs.statSync(resolved).isDirectory()) {
    res.status(404).json({ error: 'Portfolio file not found.' });
    return;
  }
  const content = fs.readFileSync(resolved, 'utf8');
  res.json({ path: relPath, content });
});

// ---------- SERVER BOOTSTRAP (VITE DEV / STATIC PROD) ----------

async function startServer(): Promise<void> {
  await initMongoConnection(db);
  const PORT = 3000;
  const isProd = process.env.NODE_ENV === 'production';

  if (!isProd) {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`NetGuard Enterprise server listening on http://0.0.0.0:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start server:', err);
  process.exit(1);
});
