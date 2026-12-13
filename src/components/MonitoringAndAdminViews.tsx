import { useEffect, useMemo, useState, type FormEvent } from 'react';
import { Activity, Database, Download, FileText, FolderCode, ShieldCheck, Upload } from 'lucide-react';
import type { ChartConfiguration } from 'chart.js';
import { ChartPanel } from './ChartPanel';
import { apiRequest, downloadReportFile } from '../api';
import type { AuditLog, SecurityAlert, TrafficFlow, UserRole } from '../types';

export function MonitoringView({
  userRole,
  onTrafficChanged,
}: {
  userRole: UserRole;
  onTrafficChanged: () => Promise<void>;
}) {
  const [flows, setFlows] = useState<TrafficFlow[]>([]);
  const [stats, setStats] = useState<{ total_flows: number; total_packets: number; total_bytes: number; anomaly_flows: number }>({
    total_flows: 0,
    total_packets: 0,
    total_bytes: 0,
    anomaly_flows: 0,
  });
  const [byProtocol, setByProtocol] = useState<Array<{ protocol: string; flows: number; packets: number }>>([]);
  const [onlyAnomalies, setOnlyAnomalies] = useState(false);
  const [csvInput, setCsvInput] = useState(
    '10.10.0.10,10.10.0.20,51920,443,HTTPS,1380,120,ACK\n198.51.100.88,10.10.0.2,49100,23,TCP,64,750,SYN'
  );
  const [showImport, setShowImport] = useState(false);
  const [feedback, setFeedback] = useState<string | null>(null);

  const loadTraffic = async () => {
    const res = await apiRequest<{
      flows: TrafficFlow[];
      stats: { total_flows: number; total_packets: number; total_bytes: number; anomaly_flows: number };
      byProtocol: Array<{ protocol: string; flows: number; packets: number }>;
    }>('/api/traffic');
    setFlows(res.flows);
    setStats(res.stats);
    setByProtocol(res.byProtocol);
  };

  useEffect(() => {
    loadTraffic().catch(() => {});
  }, []);

  const handleSimulate = async (scenario: 'normal' | 'port_scan' | 'syn_flood' | 'ssh_bruteforce' | 'c2_beacon') => {
    setFeedback(null);
    const res = await apiRequest<{ inserted: number; anomalies: number }>('/api/traffic/simulate', {
      method: 'POST',
      body: JSON.stringify({ scenario }),
    });
    setFeedback(`Simulated ${res.inserted} flow(s); flagged ${res.anomalies} suspicious flow(s).`);
    await loadTraffic();
    await onTrafficChanged();
  };

  const handleImport = async (e: FormEvent) => {
    e.preventDefault();
    const res = await apiRequest<{ imported: number; anomalies: number }>('/api/traffic/import', {
      method: 'POST',
      body: JSON.stringify({ csvData: csvInput }),
    });
    setShowImport(false);
    setFeedback(`Imported ${res.imported} PCAP/CSV summary flow(s); flagged ${res.anomalies} anomalies.`);
    await loadTraffic();
    await onTrafficChanged();
  };

  const chartConfig: ChartConfiguration = useMemo(() => {
    return {
      type: 'bar',
      data: {
        labels: byProtocol.map((p) => p.protocol),
        datasets: [
          {
            label: 'Packet Count',
            data: byProtocol.map((p) => p.packets),
            backgroundColor: '#1D4ED8',
            borderRadius: 6,
          },
        ],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        plugins: { legend: { display: false } },
        scales: {
          y: { beginAtZero: true, grid: { color: '#F1F5F9' } },
          x: { grid: { display: false } },
        },
      },
    };
  }, [byProtocol]);

  const visibleFlows = onlyAnomalies ? flows.filter((f) => f.anomaly_flag === 1) : flows;
  const canSimulate = userRole === 'admin' || userRole === 'operator';

  return (
    <div className="space-y-6">
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="bg-white border border-slate-200 rounded-xl p-4">
          <p className="text-xs text-slate-500">Captured Flows</p>
          <p className="mt-1 font-mono text-2xl font-semibold text-slate-900 tabular-nums">{stats.total_flows}</p>
        </div>
        <div className="bg-white border border-slate-200 rounded-xl p-4">
          <p className="text-xs text-slate-500">Total Packets</p>
          <p className="mt-1 font-mono text-2xl font-semibold text-slate-900 tabular-nums">{stats.total_packets.toLocaleString()}</p>
        </div>
        <div className="bg-white border border-slate-200 rounded-xl p-4">
          <p className="text-xs text-slate-500">Observed Volume</p>
          <p className="mt-1 font-mono text-2xl font-semibold text-slate-900 tabular-nums">
            {(stats.total_bytes / 1024).toFixed(1)} KB
          </p>
        </div>
        <div className="bg-white border border-slate-200 rounded-xl p-4">
          <p className="text-xs text-slate-500">Flagged Anomalies</p>
          <p className={`mt-1 font-mono text-2xl font-semibold tabular-nums ${stats.anomaly_flows > 0 ? 'text-red-700' : 'text-emerald-700'}`}>
            {stats.anomaly_flows}
          </p>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        <div className="lg:col-span-5 bg-white border border-slate-200 rounded-xl p-5">
          <h2 className="font-display text-base font-semibold text-slate-900 mb-3">Traffic by Protocol</h2>
          <ChartPanel config={chartConfig} heightClass="h-52" />
        </div>

        <div className="lg:col-span-7 bg-white border border-slate-200 rounded-xl p-5 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <h2 className="font-display text-base font-semibold text-slate-900">Simulated Traffic &amp; Anomaly Generator</h2>
              <p className="text-xs text-slate-500">Inject realistic network telemetry or import authorized PCAP CSV summaries.</p>
            </div>
            {canSimulate && (
              <button
                onClick={() => setShowImport(!showImport)}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium border border-slate-300 rounded-lg hover:bg-slate-50"
              >
                <Upload className="w-3.5 h-3.5" />
                Import PCAP/CSV
              </button>
            )}
          </div>

          {canSimulate ? (
            <div className="flex flex-wrap gap-2">
              <button onClick={() => handleSimulate('normal')} className="px-3 py-2 text-xs font-medium bg-slate-900 text-white rounded-lg">
                Normal Enterprise Traffic
              </button>
              <button onClick={() => handleSimulate('port_scan')} className="px-3 py-2 text-xs font-medium bg-amber-700 text-white rounded-lg">
                Simulate Port Scan
              </button>
              <button onClick={() => handleSimulate('ssh_bruteforce')} className="px-3 py-2 text-xs font-medium bg-orange-700 text-white rounded-lg">
                Simulate SSH Brute Force
              </button>
              <button onClick={() => handleSimulate('syn_flood')} className="px-3 py-2 text-xs font-medium bg-red-700 text-white rounded-lg">
                Simulate SYN Flood Spike
              </button>
              <button onClick={() => handleSimulate('c2_beacon')} className="px-3 py-2 text-xs font-medium bg-red-800 text-white rounded-lg">
                Simulate Port 4444 C2
              </button>
            </div>
          ) : (
            <p className="text-xs text-slate-500">Read-only auditor session.</p>
          )}

          {feedback && <p className="text-xs font-medium text-blue-700">{feedback}</p>}

          {showImport && (
            <form onSubmit={handleImport} className="space-y-2 pt-2 border-t border-slate-100">
              <label className="block text-xs text-slate-600">CSV Format: src_ip,dst_ip,src_port,dst_port,protocol,packet_size,packet_count,flags</label>
              <textarea
                rows={3}
                value={csvInput}
                onChange={(e) => setCsvInput(e.target.value)}
                className="w-full p-2.5 text-xs font-mono border border-slate-300 rounded-lg"
              />
              <button type="submit" className="px-4 py-1.5 bg-blue-700 text-white text-xs font-medium rounded-lg">
                Analyze &amp; Ingest
              </button>
            </form>
          )}
        </div>
      </div>

      <div className="bg-white border border-slate-200 rounded-xl p-5 overflow-x-auto">
        <div className="flex flex-wrap items-center justify-between gap-3 mb-4">
          <h3 className="font-display text-base font-semibold text-slate-900">Captured Packet &amp; Flow Inspector</h3>
          <button
            onClick={() => setOnlyAnomalies(!onlyAnomalies)}
            className={`px-3 py-1.5 text-xs font-medium rounded-lg border ${
              onlyAnomalies ? 'bg-red-50 border-red-300 text-red-700' : 'border-slate-300 text-slate-700'
            }`}
          >
            {onlyAnomalies ? 'Showing Anomalies Only' : 'Filter Anomalies Only'}
          </button>
        </div>

        <table className="w-full text-left border-collapse text-sm">
          <thead>
            <tr className="border-b border-slate-200 text-xs text-slate-500">
              <th className="py-2.5 pr-4">Source</th>
              <th className="py-2.5 pr-4">Destination</th>
              <th className="py-2.5 pr-4">Protocol / Flags</th>
              <th className="py-2.5 pr-4 text-right">Packets</th>
              <th className="py-2.5 pr-4 text-right">Size (B)</th>
              <th className="py-2.5 pr-4">Detection Analysis</th>
              <th className="py-2.5">Captured</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100">
            {visibleFlows.map((f) => (
              <tr key={f.id} className={f.anomaly_flag ? 'bg-red-50/40' : 'hover:bg-slate-50'}>
                <td className="py-2.5 pr-4 font-mono text-xs text-slate-800 tabular-nums">
                  {f.src_ip}:{f.src_port}
                </td>
                <td className="py-2.5 pr-4 font-mono text-xs text-slate-800 tabular-nums">
                  {f.dst_ip}:{f.dst_port}
                </td>
                <td className="py-2.5 pr-4 text-xs font-mono text-slate-600">
                  {f.protocol} · {f.flags}
                </td>
                <td className="py-2.5 pr-4 text-right font-mono text-xs text-slate-900 tabular-nums">{f.packet_count}</td>
                <td className="py-2.5 pr-4 text-right font-mono text-xs text-slate-600 tabular-nums">{f.packet_size}</td>
                <td className="py-2.5 pr-4 text-xs">
                  {f.anomaly_flag ? <span className="text-red-700 font-medium">{f.anomaly_reason}</span> : <span className="text-emerald-700">Normal</span>}
                </td>
                <td className="py-2.5 font-mono text-xs text-slate-500 tabular-nums">{f.captured_at}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}

export function AlertsView({
  userRole,
  onChanged,
}: {
  userRole: UserRole;
  onChanged: () => Promise<void>;
}) {
  const [alerts, setAlerts] = useState<SecurityAlert[]>([]);
  const [severityFilter, setSeverityFilter] = useState('All');
  const [statusFilter, setStatusFilter] = useState('All');

  const loadAlerts = async () => {
    const res = await apiRequest<{ alerts: SecurityAlert[] }>('/api/alerts');
    setAlerts(res.alerts);
  };

  useEffect(() => {
    loadAlerts().catch(() => {});
  }, []);

  const handleUpdate = async (id: number, status: 'Acknowledged' | 'Resolved' | 'Open') => {
    await apiRequest(`/api/alerts/${id}`, {
      method: 'PATCH',
      body: JSON.stringify({ status }),
    });
    await loadAlerts();
    await onChanged();
  };

  const filtered = alerts.filter(
    (a) => (severityFilter === 'All' || a.severity === severityFilter) && (statusFilter === 'All' || a.status === statusFilter)
  );
  const canTriage = userRole === 'admin' || userRole === 'operator';

  return (
    <div className="space-y-6">
      <div className="bg-white border border-slate-200 rounded-xl p-5 flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="font-display text-base font-semibold text-slate-900">Security Alert Management &amp; Incident Triage</h2>
          <p className="text-xs text-slate-500 mt-0.5">Track alerts from configuration drift, firewall auditing, device availability, and traffic anomalies.</p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <select
            value={severityFilter}
            onChange={(e) => setSeverityFilter(e.target.value)}
            className="px-3 py-1.5 text-xs border border-slate-300 rounded-lg bg-white"
          >
            <option value="All">All Severities</option>
            <option value="Critical">Critical</option>
            <option value="High">High</option>
            <option value="Medium">Medium</option>
            <option value="Low">Low</option>
          </select>
          <select
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value)}
            className="px-3 py-1.5 text-xs border border-slate-300 rounded-lg bg-white"
          >
            <option value="All">All Statuses</option>
            <option value="Open">Open</option>
            <option value="Acknowledged">Acknowledged</option>
            <option value="Resolved">Resolved</option>
          </select>
        </div>
      </div>

      <div className="bg-white border border-slate-200 rounded-xl divide-y divide-slate-100">
        {filtered.map((a) => (
          <div key={a.id} className="p-5 flex flex-col lg:flex-row lg:items-center justify-between gap-4">
            <div className="space-y-1">
              <div className="flex flex-wrap items-center gap-2 text-xs">
                <span
                  className={`font-semibold ${
                    a.severity === 'Critical'
                      ? 'text-red-700'
                      : a.severity === 'High'
                        ? 'text-orange-700'
                        : a.severity === 'Medium'
                          ? 'text-amber-700'
                          : 'text-blue-700'
                  }`}
                >
                  {a.severity}
                </span>
                <span aria-hidden="true">·</span>
                <span className="font-medium text-slate-700">{a.category}</span>
                <span aria-hidden="true">·</span>
                <span className="font-mono text-slate-500">{a.hostname}</span>
                <span aria-hidden="true">·</span>
                <span className="font-mono text-slate-400 tabular-nums">{a.created_at}</span>
              </div>
              <p className="text-sm font-semibold text-slate-900">{a.title}</p>
              <p className="text-xs text-slate-600">{a.description}</p>
              {(a.acknowledged_by || a.resolved_by) && (
                <p className="text-xs text-slate-500">
                  {a.acknowledged_by ? `Acknowledged by ${a.acknowledged_by} (${a.acknowledged_at})` : ''}{' '}
                  {a.resolved_by ? `· Resolved by ${a.resolved_by} (${a.resolved_at})` : ''}
                </p>
              )}
            </div>

            <div className="flex items-center gap-2 shrink-0">
              <span className="text-xs font-medium text-slate-700 mr-2">{a.status}</span>
              {canTriage && a.status === 'Open' && (
                <button
                  onClick={() => handleUpdate(a.id, 'Acknowledged')}
                  className="px-3 py-1.5 text-xs font-medium border border-slate-300 rounded-lg hover:bg-slate-50"
                >
                  Acknowledge
                </button>
              )}
              {canTriage && a.status !== 'Resolved' && (
                <button
                  onClick={() => handleUpdate(a.id, 'Resolved')}
                  className="px-3 py-1.5 text-xs font-medium bg-blue-700 text-white rounded-lg hover:bg-blue-800"
                >
                  Resolve
                </button>
              )}
            </div>
          </div>
        ))}
        {filtered.length === 0 && <div className="p-8 text-center text-sm text-slate-500">No security alerts match the active filter.</div>}
      </div>
    </div>
  );
}

export function ReportsView() {
  const [downloading, setDownloading] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const reportSections = [
    { id: 'full', title: 'Complete Enterprise Security Audit Report', desc: 'Executive security score, device inventory, firewall findings, configuration drift, alerts, and traffic summary.', supportsCsv: false },
    { id: 'devices', title: 'Network Device Inventory', desc: 'Hostnames, IPv4/MAC addresses, vendors, OS versions, locations, and availability status.', supportsCsv: true },
    { id: 'changes', title: 'Configuration Change & Drift History', desc: 'SHA-256 baseline comparisons, authorized updates, and unauthorized change events.', supportsCsv: true },
    { id: 'firewall', title: 'Firewall Security Audit Findings', desc: 'Evaluated ACL rules, risk severity, policy violations, and remediation recommendations.', supportsCsv: true },
    { id: 'alerts', title: 'Security Alerts & Incident Log', desc: 'All Critical/High/Medium/Low alerts with acknowledgement and resolution timestamps.', supportsCsv: true },
    { id: 'traffic', title: 'Network Monitoring & Traffic Anomalies', desc: 'Protocol distribution, flow counts, packet volumes, and anomaly flags.', supportsCsv: true },
  ];

  const handleExport = async (format: 'csv' | 'pdf', section: string) => {
    setError(null);
    setDownloading(`${section}-${format}`);
    try {
      await downloadReportFile(format, section);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Export failed.');
    } finally {
      setDownloading(null);
    }
  };

  return (
    <div className="space-y-6">
      <div className="bg-white border border-slate-200 rounded-xl p-6">
        <div className="flex items-start justify-between gap-4">
          <div>
            <h2 className="font-display text-lg font-semibold text-slate-900">Reports &amp; Compliance Exports</h2>
            <p className="mt-1 text-sm text-slate-600">
              Generate real-time PDF executive security audits and CSV datasets directly from the SQLite database.
            </p>
          </div>
          <FileText className="w-6 h-6 text-blue-700 shrink-0" />
        </div>
        {error && <div className="mt-4 p-3 bg-red-50 border border-red-200 rounded-lg text-xs text-red-700">{error}</div>}
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 gap-5">
        {reportSections.map((sec) => (
          <div key={sec.id} className="bg-white border border-slate-200 rounded-xl p-5 flex flex-col justify-between gap-4">
            <div>
              <h3 className="font-display text-base font-semibold text-slate-900">{sec.title}</h3>
              <p className="mt-1 text-xs text-slate-600 leading-relaxed">{sec.desc}</p>
            </div>
            <div className="flex items-center gap-3 pt-2 border-t border-slate-100">
              <button
                disabled={downloading !== null}
                onClick={() => handleExport('pdf', sec.id)}
                className="inline-flex items-center gap-1.5 px-4 py-2 bg-blue-700 hover:bg-blue-800 text-white text-xs font-medium rounded-lg whitespace-nowrap disabled:opacity-50"
              >
                <Download className="w-3.5 h-3.5" />
                {downloading === `${sec.id}-pdf` ? 'Generating PDF...' : 'Download PDF'}
              </button>
              {sec.supportsCsv && (
                <button
                  disabled={downloading !== null}
                  onClick={() => handleExport('csv', sec.id)}
                  className="inline-flex items-center gap-1.5 px-4 py-2 border border-slate-300 hover:bg-slate-50 text-slate-700 text-xs font-medium rounded-lg whitespace-nowrap disabled:opacity-50"
                >
                  <Download className="w-3.5 h-3.5" />
                  {downloading === `${sec.id}-csv` ? 'Exporting CSV...' : 'Export CSV'}
                </button>
              )}
            </div>
          </div>
        ))}
      </div>
    </div>
  );
}

interface ManagedUser {
  id: number;
  username: string;
  email: string;
  role: UserRole;
  full_name: string;
  is_active: number;
  last_login: string | null;
}

export function SettingsView({ userRole }: { userRole: UserRole }) {
  const [settings, setSettings] = useState<Record<string, string>>({});
  const [users, setUsers] = useState<ManagedUser[]>([]);
  const [auditLogs, setAuditLogs] = useState<AuditLog[]>([]);
  const [portfolioFiles, setPortfolioFiles] = useState<Array<{ path: string; size: number }>>([]);
  const [selectedFile, setSelectedFile] = useState<{ path: string; content: string } | null>(null);
  const [activeTab, setActiveTab] = useState<'general' | 'rbac' | 'audit' | 'python'>('general');
  const [savedMsg, setSavedMsg] = useState<string | null>(null);
  const [dbStatus, setDbStatus] = useState<{
    primaryStore: string;
    mongo: {
      configured: boolean;
      connected: boolean;
      databaseName: string;
      lastSyncAt: string | null;
      lastError: string | null;
      collectionCounts: Record<string, number>;
    };
  } | null>(null);
  const [syncingMongo, setSyncingMongo] = useState(false);
  const [mongoFeedback, setMongoFeedback] = useState<string | null>(null);

  const loadData = async () => {
    const [sRes, aRes, pRes, dbRes] = await Promise.all([
      apiRequest<{ settings: Record<string, string> }>('/api/settings'),
      apiRequest<{ logs: AuditLog[] }>('/api/audit-logs?limit=80'),
      apiRequest<{ files: Array<{ path: string; size: number }> }>('/api/portfolio/files'),
      apiRequest<{
        primaryStore: string;
        mongo: {
          configured: boolean;
          connected: boolean;
          databaseName: string;
          lastSyncAt: string | null;
          lastError: string | null;
          collectionCounts: Record<string, number>;
        };
      }>('/api/database/status'),
    ]);
    setSettings(sRes.settings);
    setAuditLogs(aRes.logs);
    setPortfolioFiles(pRes.files);
    setDbStatus(dbRes);
    if (userRole === 'admin') {
      const uRes = await apiRequest<{ users: ManagedUser[] }>('/api/users');
      setUsers(uRes.users);
    }
  };

  useEffect(() => {
    loadData().catch(() => {});
  }, [userRole]);

  const handleSyncMongo = async () => {
    setSyncingMongo(true);
    setMongoFeedback(null);
    try {
      const res = await apiRequest<{ ok: boolean; mongo: NonNullable<typeof dbStatus>['mongo']; counts: Record<string, number> }>('/api/database/sync-mongo', {
        method: 'POST',
      });
      setDbStatus((prev) => (prev ? { ...prev, mongo: res.mongo } : prev));
      setMongoFeedback(`Synced ${Object.keys(res.counts).length} collections to MongoDB database "${res.mongo.databaseName}".`);
    } catch (err) {
      setMongoFeedback(err instanceof Error ? err.message : 'MongoDB sync failed.');
    } finally {
      setSyncingMongo(false);
    }
  };

  const handleSaveSettings = async (e: FormEvent) => {
    e.preventDefault();
    setSavedMsg(null);
    await apiRequest('/api/settings', {
      method: 'PUT',
      body: JSON.stringify({ settings }),
    });
    setSavedMsg('System security settings updated.');
  };

  const handleRoleChange = async (userId: number, role: UserRole) => {
    await apiRequest(`/api/users/${userId}/role`, {
      method: 'PATCH',
      body: JSON.stringify({ role }),
    });
    await loadData();
  };

  const handleViewPythonFile = async (filePath: string) => {
    const res = await apiRequest<{ path: string; content: string }>(`/api/portfolio/file-content?path=${encodeURIComponent(filePath)}`);
    setSelectedFile(res);
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center gap-1 p-1 bg-slate-200/70 rounded-lg w-fit">
        {[
          { key: 'general', label: 'Automation & Security Policy' },
          ...(userRole === 'admin' ? [{ key: 'rbac', label: 'User RBAC Management' }] : []),
          { key: 'audit', label: 'Security Audit Logs' },
          { key: 'python', label: 'Python Flask Portfolio Codebase' },
        ].map((tab) => (
          <button
            key={tab.key}
            onClick={() => setActiveTab(tab.key as 'general' | 'rbac' | 'audit' | 'python')}
            className={`px-3.5 py-2 text-xs font-medium rounded-md transition-colors whitespace-nowrap ${
              activeTab === tab.key ? 'bg-white text-slate-900 shadow-sm' : 'text-slate-600 hover:text-slate-900'
            }`}
          >
            {tab.label}
          </button>
        ))}
      </div>

      {activeTab === 'general' && (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
          <form onSubmit={handleSaveSettings} className="lg:col-span-7 bg-white border border-slate-200 rounded-xl p-6 space-y-4">
            <div className="flex items-center gap-2">
              <ShieldCheck className="w-5 h-5 text-blue-700" />
              <h2 className="font-display text-base font-semibold text-slate-900">System Security &amp; Automation Parameters</h2>
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-700 mb-1">Authorized Subnets Allowlist (Comma-Separated CIDRs)</label>
              <input
                type="text"
                disabled={userRole !== 'admin'}
                value={settings.authorized_subnets || ''}
                onChange={(e) => setSettings({ ...settings, authorized_subnets: e.target.value })}
                className="w-full px-3 py-2 text-sm border border-slate-300 rounded-lg font-mono disabled:bg-slate-50"
              />
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1">Network Simulation Mode</label>
                <select
                  disabled={userRole !== 'admin'}
                  value={settings.simulation_mode || 'python_lightweight_sim'}
                  onChange={(e) => setSettings({ ...settings, simulation_mode: e.target.value })}
                  className="w-full px-3 py-2 text-sm border border-slate-300 rounded-lg bg-white disabled:bg-slate-50"
                >
                  <option value="python_lightweight_sim">Lightweight Python Simulated Lab</option>
                  <option value="gns3_api">GNS3 / Containerlab Connector</option>
                  <option value="netmiko_ssh">Direct Netmiko / Paramiko SSH</option>
                </select>
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1">Traffic Spike Threshold (Packets/Flow)</label>
                <input
                  type="number"
                  disabled={userRole !== 'admin'}
                  value={settings.traffic_volume_threshold || '500'}
                  onChange={(e) => setSettings({ ...settings, traffic_volume_threshold: e.target.value })}
                  className="w-full px-3 py-2 text-sm border border-slate-300 rounded-lg font-mono disabled:bg-slate-50"
                />
              </div>
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-700 mb-1">Scheduled SHA-256 Integrity Interval (Minutes)</label>
              <input
                type="number"
                disabled={userRole !== 'admin'}
                value={settings.integrity_check_interval_min || '15'}
                onChange={(e) => setSettings({ ...settings, integrity_check_interval_min: e.target.value })}
                className="w-40 px-3 py-2 text-sm border border-slate-300 rounded-lg font-mono disabled:bg-slate-50"
              />
            </div>

            {savedMsg && <p className="text-xs font-medium text-emerald-700">{savedMsg}</p>}
            {userRole === 'admin' ? (
              <button type="submit" className="px-4 py-2 bg-blue-700 hover:bg-blue-800 text-white text-xs font-medium rounded-lg">
                Save Policy Settings
              </button>
            ) : (
              <p className="text-xs text-slate-500">Only Administrators can modify system-wide security policies.</p>
            )}
          </form>

          <div className="lg:col-span-5 bg-white border border-slate-200 rounded-xl p-6 space-y-4">
            <div className="flex items-center gap-2">
              <Database className="w-5 h-5 text-blue-700" />
              <h2 className="font-display text-base font-semibold text-slate-900">MongoDB &amp; Persistence Status</h2>
            </div>

            {dbStatus ? (
              <div className="space-y-3 text-xs">
                <div className="flex justify-between py-1.5 border-b border-slate-100">
                  <span className="text-slate-500">Local Store</span>
                  <span className="font-mono text-slate-800">{dbStatus.primaryStore}</span>
                </div>
                <div className="flex justify-between py-1.5 border-b border-slate-100">
                  <span className="text-slate-500">MongoDB Connection</span>
                  <span className={`font-semibold ${dbStatus.mongo.connected ? 'text-emerald-700' : 'text-amber-700'}`}>
                    {dbStatus.mongo.connected ? `Connected (${dbStatus.mongo.databaseName})` : dbStatus.mongo.configured ? 'Connection Error' : 'Not Configured'}
                  </span>
                </div>
                {dbStatus.mongo.lastSyncAt && (
                  <div className="flex justify-between py-1.5 border-b border-slate-100">
                    <span className="text-slate-500">Last MongoDB Sync</span>
                    <span className="font-mono text-slate-700 tabular-nums">{dbStatus.mongo.lastSyncAt}</span>
                  </div>
                )}
                {!dbStatus.mongo.connected && (
                  <p className="text-slate-600 leading-relaxed">
                    Add your MongoDB Atlas or server connection string as <span className="font-mono font-semibold">MONGODB_URI</span> in{' '}
                    <span className="font-semibold">Settings → Secrets</span> so all 11 collections mirror live into MongoDB.
                  </p>
                )}
                {dbStatus.mongo.lastError && (
                  <p className="text-red-700 font-medium">{dbStatus.mongo.lastError}</p>
                )}

                {Object.keys(dbStatus.mongo.collectionCounts).length > 0 && (
                  <div className="pt-2">
                    <p className="font-medium text-slate-700 mb-1.5">Synced MongoDB Collections</p>
                    <div className="grid grid-cols-2 gap-1.5 font-mono text-[11px]">
                      {Object.entries(dbStatus.mongo.collectionCounts).map(([col, count]) => (
                        <div key={col} className="flex justify-between px-2 py-1 bg-slate-50 rounded border border-slate-100">
                          <span className="truncate text-slate-700">{col}</span>
                          <span className="tabular-nums font-semibold text-slate-900">{count}</span>
                        </div>
                      ))}
                    </div>
                  </div>
                )}

                {mongoFeedback && <p className="text-blue-700 font-medium">{mongoFeedback}</p>}

                {userRole === 'admin' && (
                  <button
                    type="button"
                    disabled={syncingMongo}
                    onClick={handleSyncMongo}
                    className="w-full py-2 px-4 bg-slate-900 hover:bg-slate-800 text-white text-xs font-medium rounded-lg disabled:opacity-50"
                  >
                    {syncingMongo ? 'Syncing Collections...' : 'Sync All Collections to MongoDB Now'}
                  </button>
                )}
              </div>
            ) : (
              <p className="text-xs text-slate-500">Checking storage status...</p>
            )}
          </div>
        </div>
      )}

      {activeTab === 'rbac' && userRole === 'admin' && (
        <div className="bg-white border border-slate-200 rounded-xl p-5 overflow-x-auto">
          <h2 className="font-display text-base font-semibold text-slate-900 mb-4">User Accounts &amp; Role-Based Access Control</h2>
          <table className="w-full text-left border-collapse text-sm">
            <thead>
              <tr className="border-b border-slate-200 text-xs text-slate-500">
                <th className="py-2.5 pr-4">Username</th>
                <th className="py-2.5 pr-4">Full Name</th>
                <th className="py-2.5 pr-4">Email</th>
                <th className="py-2.5 pr-4">Role</th>
                <th className="py-2.5">Last Login</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {users.map((u) => (
                <tr key={u.id}>
                  <td className="py-2.5 pr-4 font-mono text-xs font-semibold text-slate-900">{u.username}</td>
                  <td className="py-2.5 pr-4 text-xs text-slate-700">{u.full_name}</td>
                  <td className="py-2.5 pr-4 text-xs text-slate-500">{u.email}</td>
                  <td className="py-2.5 pr-4">
                    <select
                      value={u.role}
                      onChange={(e) => handleRoleChange(u.id, e.target.value as UserRole)}
                      className="px-2.5 py-1 text-xs border border-slate-300 rounded bg-white"
                    >
                      <option value="admin">admin</option>
                      <option value="operator">operator</option>
                      <option value="auditor">auditor</option>
                    </select>
                  </td>
                  <td className="py-2.5 font-mono text-xs text-slate-500 tabular-nums">{u.last_login || 'Never'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {activeTab === 'audit' && (
        <div className="bg-white border border-slate-200 rounded-xl p-5 overflow-x-auto">
          <div className="flex items-center gap-2 mb-4">
            <Activity className="w-4 h-4 text-blue-700" />
            <h2 className="font-display text-base font-semibold text-slate-900">Immutable Security Audit Trail</h2>
          </div>
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="border-b border-slate-200 text-slate-500">
                <th className="py-2 pr-4">Timestamp</th>
                <th className="py-2 pr-4">User</th>
                <th className="py-2 pr-4">Action</th>
                <th className="py-2 pr-4">Target</th>
                <th className="py-2 pr-4">Details</th>
                <th className="py-2">Outcome</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {auditLogs.map((l) => (
                <tr key={l.id}>
                  <td className="py-2 pr-4 font-mono text-slate-500 tabular-nums">{l.created_at}</td>
                  <td className="py-2 pr-4 font-semibold text-slate-900">{l.username}</td>
                  <td className="py-2 pr-4 font-mono text-slate-700">{l.action}</td>
                  <td className="py-2 pr-4 font-mono text-slate-600">{l.target_resource}</td>
                  <td className="py-2 pr-4 text-slate-600">{l.details}</td>
                  <td className={`py-2 font-semibold ${l.status === 'SUCCESS' ? 'text-emerald-700' : 'text-red-700'}`}>{l.status}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {activeTab === 'python' && (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
          <div className="lg:col-span-4 bg-white border border-slate-200 rounded-xl p-5">
            <div className="flex items-center gap-2 mb-3">
              <FolderCode className="w-4 h-4 text-blue-700" />
              <h2 className="font-display text-sm font-semibold text-slate-900">Python 3 + Flask + SQLAlchemy Codebase</h2>
            </div>
            <p className="text-xs text-slate-500 mb-3">
              Complete modular Windows 10/11 portfolio deliverable inside <span className="font-mono">/python_project</span>.
            </p>
            <div className="max-h-96 overflow-y-auto divide-y divide-slate-100 text-xs">
              {portfolioFiles.map((f) => (
                <button
                  key={f.path}
                  onClick={() => handleViewPythonFile(f.path)}
                  className={`w-full text-left py-2 px-2 hover:bg-slate-50 flex items-center justify-between gap-2 ${
                    selectedFile?.path === f.path ? 'bg-blue-50 text-blue-800 font-medium' : 'text-slate-700'
                  }`}
                >
                  <span className="font-mono truncate">{f.path}</span>
                  <span className="text-slate-400 tabular-nums shrink-0">{f.size}B</span>
                </button>
              ))}
            </div>
          </div>

          <div className="lg:col-span-8 bg-slate-950 border border-slate-800 rounded-xl p-5 text-slate-100">
            {selectedFile ? (
              <>
                <p className="text-xs font-mono text-blue-400 mb-3">python_project/{selectedFile.path}</p>
                <pre className="text-xs font-mono overflow-x-auto max-h-[28rem] overflow-y-auto whitespace-pre-wrap leading-relaxed">
                  {selectedFile.content}
                </pre>
              </>
            ) : (
              <p className="text-xs text-slate-400">Select a Python, Flask, Jinja2, Ansible, or unit test file on the left to inspect its source code.</p>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
