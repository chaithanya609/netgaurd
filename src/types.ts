export type UserRole = 'admin' | 'operator' | 'auditor';

export type PageKey =
  | 'dashboard'
  | 'devices'
  | 'discovery'
  | 'config'
  | 'backups'
  | 'changes'
  | 'firewall'
  | 'monitoring'
  | 'alerts'
  | 'reports'
  | 'settings';

export interface AuthUser {
  id: number;
  username: string;
  email?: string;
  role: UserRole;
  fullName: string;
}

export interface Device {
  id: number;
  hostname: string;
  ip_address: string;
  mac_address: string;
  device_type: 'Router' | 'Switch' | 'Firewall' | 'Server';
  vendor: string;
  os_version: string;
  location: string;
  status: 'online' | 'offline' | 'degraded';
  ssh_port: number;
  ssh_username: string;
  authorized: number;
  last_seen: string;
  created_at: string;
  current_hash?: string;
  baseline_hash?: string;
}

export interface ConfigTemplateMeta {
  id: string;
  name: string;
  category: string;
  description: string;
  fields: Array<{
    key: string;
    label: string;
    defaultValue: string;
    placeholder: string;
  }>;
}

export interface DeviceConfig {
  id: number;
  device_id: number;
  config_text: string;
  config_hash: string;
  template_name: string;
  version: number;
  is_baseline: number;
  deployed_by: string;
  deployed_at: string;
  status: string;
}

export interface ConfigBackup {
  id: number;
  device_id: number;
  hostname: string;
  ip_address: string;
  backup_label: string;
  config_text: string;
  config_hash: string;
  integrity_verified: number;
  backup_type: string;
  created_by: string;
  created_at: string;
}

export interface DiffLine {
  lineNumberOld: number | null;
  lineNumberNew: number | null;
  type: 'unchanged' | 'removed' | 'added';
  content: string;
}

export interface ConfigChange {
  id: number;
  device_id: number;
  hostname: string;
  ip_address: string;
  previous_hash: string;
  new_hash: string;
  previous_config: string;
  new_config: string;
  diff_summary: string;
  is_authorized: number;
  severity: 'Critical' | 'High' | 'Medium' | 'Low';
  detected_at: string;
  resolved: number;
  resolved_by: string | null;
}

export interface FirewallRule {
  id: number;
  device_id: number;
  hostname: string;
  rule_order: number;
  rule_name: string;
  action: 'ALLOW' | 'DENY';
  direction: 'INBOUND' | 'OUTBOUND';
  protocol: string;
  source_cidr: string;
  destination_cidr: string;
  destination_port: string;
  description: string;
  enabled: number;
  audit_status: string;
  audit_findings: string;
  last_audited_at: string | null;
}

export interface FirewallFinding {
  ruleId: number | null;
  ruleName: string;
  category: string;
  severity: 'Critical' | 'High' | 'Medium' | 'Low';
  issue: string;
  recommendation: string;
}

export interface SecurityAlert {
  id: number;
  device_id: number | null;
  hostname: string;
  title: string;
  description: string;
  category: string;
  severity: 'Critical' | 'High' | 'Medium' | 'Low';
  status: 'Open' | 'Acknowledged' | 'Resolved';
  source_module: string;
  acknowledged_by: string | null;
  acknowledged_at: string | null;
  resolved_by: string | null;
  resolved_at: string | null;
  created_at: string;
}

export interface TrafficFlow {
  id: number;
  src_ip: string;
  dst_ip: string;
  src_port: number;
  dst_port: number;
  protocol: string;
  packet_size: number;
  packet_count: number;
  flags: string;
  anomaly_flag: number;
  anomaly_reason: string;
  captured_at: string;
}

export interface AuditLog {
  id: number;
  user_id: number | null;
  username: string;
  action: string;
  target_resource: string;
  details: string;
  ip_address: string;
  status: string;
  created_at: string;
}

export interface DashboardPayload {
  posture: {
    score: number;
    totalDevices: number;
    activeDevices: number;
    offlineDevices: number;
    configChanges: number;
    unauthorizedDrifts: number;
    openAlerts: number;
    criticalAlerts: number;
    firewallCompliance: number;
  };
  protocolDist: Array<{ protocol: string; flows: number; packets: number }>;
  trafficTimeline: Array<{ bucket: string; packets: number; anomalous_packets: number }>;
  alertSeverityDist: Array<{ severity: string; count: number }>;
  recentActivities: AuditLog[];
  recentAlerts: SecurityAlert[];
}
