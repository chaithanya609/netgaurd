import { useMemo, useState, type FormEvent } from 'react';
import { Plus, Search, Radar, Trash2, ArrowUpDown, RefreshCw } from 'lucide-react';
import type { ChartConfiguration } from 'chart.js';
import { ChartPanel } from './ChartPanel';
import { apiRequest } from '../api';
import type { DashboardPayload, Device, PageKey, UserRole } from '../types';

export function DashboardView({
  data,
  onNavigate,
  onRefresh,
}: {
  data: DashboardPayload | null;
  onNavigate: (page: PageKey) => void;
  onRefresh: () => void;
}) {
  const trafficConfig: ChartConfiguration = useMemo(() => {
    const labels = (data?.trafficTimeline || []).map((t) => t.bucket || '00:00');
    const normalSeries = (data?.trafficTimeline || []).map((t) => t.packets);
    const anomalySeries = (data?.trafficTimeline || []).map((t) => t.anomalous_packets);

    return {
      type: 'line',
      data: {
        labels: labels.length ? labels : ['No Traffic'],
        datasets: [
          {
            label: 'Total Packets',
            data: normalSeries.length ? normalSeries : [0],
            borderColor: '#1D4ED8',
            backgroundColor: 'rgba(29, 78, 216, 0.1)',
            fill: true,
            tension: 0.3,
            pointRadius: 3,
          },
          {
            label: 'Anomalous Packets',
            data: anomalySeries.length ? anomalySeries : [0],
            borderColor: '#DC2626',
            backgroundColor: 'rgba(220, 38, 38, 0.08)',
            fill: true,
            tension: 0.3,
            pointRadius: 3,
          },
        ],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        plugins: {
          legend: { position: 'bottom', labels: { boxWidth: 12, font: { family: 'DM Sans' } } },
        },
        scales: {
          y: { beginAtZero: true, grid: { color: '#F1F5F9' } },
          x: { grid: { display: false } },
        },
      },
    };
  }, [data]);

  const protocolConfig: ChartConfiguration = useMemo(() => {
    const protos = data?.protocolDist || [];
    return {
      type: 'doughnut',
      data: {
        labels: protos.length ? protos.map((p) => p.protocol) : ['None'],
        datasets: [
          {
            data: protos.length ? protos.map((p) => p.packets) : [1],
            backgroundColor: ['#1D4ED8', '#0F172A', '#0284C7', '#D97706', '#16A34A', '#DC2626'],
            borderWidth: 2,
            borderColor: '#FFFFFF',
          },
        ],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        cutout: '64%',
        plugins: {
          legend: { position: 'right', labels: { boxWidth: 12, font: { family: 'DM Sans' } } },
        },
      },
    };
  }, [data]);

  const severityConfig: ChartConfiguration = useMemo(() => {
    const map = new Map((data?.alertSeverityDist || []).map((a) => [a.severity, a.count]));
    return {
      type: 'bar',
      data: {
        labels: ['Critical', 'High', 'Medium', 'Low'],
        datasets: [
          {
            label: 'Open Alerts',
            data: [map.get('Critical') || 0, map.get('High') || 0, map.get('Medium') || 0, map.get('Low') || 0],
            backgroundColor: ['#DC2626', '#EA580C', '#D97706', '#2563EB'],
            borderRadius: 6,
          },
        ],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        plugins: { legend: { display: false } },
        scales: {
          y: { beginAtZero: true, ticks: { stepSize: 1 }, grid: { color: '#F1F5F9' } },
          x: { grid: { display: false } },
        },
      },
    };
  }, [data]);

  if (!data) {
    return (
      <div className="space-y-6">
        <div className="grid grid-cols-2 lg:grid-cols-6 gap-4">
          {Array.from({ length: 6 }).map((_, idx) => (
            <div key={idx} className="h-24 bg-white border border-slate-200 rounded-xl animate-pulse" />
          ))}
        </div>
        <div className="h-72 bg-white border border-slate-200 rounded-xl animate-pulse" />
      </div>
    );
  }

  const p = data.posture;
  const scoreTone = p.score >= 80 ? 'text-emerald-700' : p.score >= 60 ? 'text-amber-700' : 'text-red-700';

  return (
    <div className="space-y-6">
      {/* Primary KPI Strip */}
      <div className="grid grid-cols-2 md:grid-cols-3 xl:grid-cols-6 gap-4">
        <div className="bg-white border border-slate-200 rounded-xl p-4">
          <p className="text-xs font-medium text-slate-500">Total Devices</p>
          <p className="mt-2 font-mono text-2xl font-semibold text-slate-900 tabular-nums">{p.totalDevices}</p>
          <p className="mt-1 text-xs text-slate-500 tabular-nums">{p.activeDevices} active / {p.offlineDevices} offline</p>
        </div>
        <div className="bg-white border border-slate-200 rounded-xl p-4">
          <p className="text-xs font-medium text-slate-500">Active Devices</p>
          <p className="mt-2 font-mono text-2xl font-semibold text-emerald-700 tabular-nums">{p.activeDevices}</p>
          <p className="mt-1 text-xs text-slate-500">Reachable via SSH/ICMP</p>
        </div>
        <div className="bg-white border border-slate-200 rounded-xl p-4">
          <p className="text-xs font-medium text-slate-500">Offline Devices</p>
          <p className={`mt-2 font-mono text-2xl font-semibold tabular-nums ${p.offlineDevices > 0 ? 'text-red-700' : 'text-slate-900'}`}>
            {p.offlineDevices}
          </p>
          <p className="mt-1 text-xs text-slate-500">Requires probe check</p>
        </div>
        <div className="bg-white border border-slate-200 rounded-xl p-4">
          <p className="text-xs font-medium text-slate-500">Config Changes</p>
          <p className="mt-2 font-mono text-2xl font-semibold text-slate-900 tabular-nums">{p.configChanges}</p>
          <p className="mt-1 text-xs text-slate-500 tabular-nums">{p.unauthorizedDrifts} unresolved drifts</p>
        </div>
        <div className="bg-white border border-slate-200 rounded-xl p-4">
          <p className="text-xs font-medium text-slate-500">Critical Alerts</p>
          <p className={`mt-2 font-mono text-2xl font-semibold tabular-nums ${p.criticalAlerts > 0 ? 'text-red-700' : 'text-slate-900'}`}>
            {p.criticalAlerts}
          </p>
          <p className="mt-1 text-xs text-slate-500 tabular-nums">{p.openAlerts} total open issues</p>
        </div>
        <div className="bg-white border border-slate-200 rounded-xl p-4">
          <p className="text-xs font-medium text-slate-500">Security Health Score</p>
          <p className={`mt-2 font-mono text-2xl font-semibold tabular-nums ${scoreTone}`}>{p.score}/100</p>
          <p className="mt-1 text-xs text-slate-500 tabular-nums">FW Compliance {p.firewallCompliance}%</p>
        </div>
      </div>

      {/* Charts Row */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        <div className="lg:col-span-5 bg-white border border-slate-200 rounded-xl p-5">
          <div className="flex items-center justify-between mb-4">
            <div>
              <h2 className="font-display text-base font-semibold text-slate-900">Network Traffic Statistics</h2>
              <p className="text-xs text-slate-500">Observed packet volume and anomaly spikes</p>
            </div>
            <button
              onClick={() => onNavigate('monitoring')}
              className="text-xs font-medium text-blue-700 hover:text-blue-800 whitespace-nowrap"
            >
              Inspect Flows
            </button>
          </div>
          <ChartPanel config={trafficConfig} heightClass="h-60" />
        </div>

        <div className="lg:col-span-4 bg-white border border-slate-200 rounded-xl p-5">
          <div className="flex items-center justify-between mb-4">
            <div>
              <h2 className="font-display text-base font-semibold text-slate-900">Protocol Distribution</h2>
              <p className="text-xs text-slate-500">TCP, UDP, HTTPS, SSH, DNS &amp; ICMP share</p>
            </div>
          </div>
          <ChartPanel config={protocolConfig} heightClass="h-60" />
        </div>

        <div className="lg:col-span-3 bg-white border border-slate-200 rounded-xl p-5">
          <div className="flex items-center justify-between mb-4">
            <div>
              <h2 className="font-display text-base font-semibold text-slate-900">Open Alert Severity</h2>
              <p className="text-xs text-slate-500">Unresolved security findings</p>
            </div>
            <button
              onClick={() => onNavigate('alerts')}
              className="text-xs font-medium text-blue-700 hover:text-blue-800 whitespace-nowrap"
            >
              Triage
            </button>
          </div>
          <ChartPanel config={severityConfig} heightClass="h-60" />
        </div>
      </div>

      {/* Bottom Split: Active Security Alerts + Recent Audit Activities */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="bg-white border border-slate-200 rounded-xl p-5">
          <div className="flex items-center justify-between mb-4">
            <h2 className="font-display text-base font-semibold text-slate-900">Active Security Issues</h2>
            <button
              onClick={onRefresh}
              className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-600 hover:text-slate-900 whitespace-nowrap"
            >
              <RefreshCw className="w-3.5 h-3.5" />
              Refresh
            </button>
          </div>
          <div className="divide-y divide-slate-100">
            {data.recentAlerts.length === 0 ? (
              <p className="py-6 text-sm text-slate-500">No active security alerts recorded.</p>
            ) : (
              data.recentAlerts.map((alert) => (
                <div key={alert.id} className="py-3 flex items-start justify-between gap-4">
                  <div className="min-w-0">
                    <p className="text-sm font-medium text-slate-900 truncate">{alert.title}</p>
                    <p className="mt-0.5 text-xs text-slate-500">
                      {alert.hostname} <span aria-hidden="true">·</span> {alert.category} <span aria-hidden="true">·</span>{' '}
                      <span className="font-mono tabular-nums">{alert.created_at}</span>
                    </p>
                  </div>
                  <div className="text-right shrink-0">
                    <span
                      className={`text-xs font-semibold ${
                        alert.severity === 'Critical'
                          ? 'text-red-700'
                          : alert.severity === 'High'
                            ? 'text-orange-700'
                            : 'text-amber-700'
                      }`}
                    >
                      {alert.severity}
                    </span>
                    <p className="text-xs text-slate-500">{alert.status}</p>
                  </div>
                </div>
              ))
            )}
          </div>
        </div>

        <div className="bg-white border border-slate-200 rounded-xl p-5">
          <div className="flex items-center justify-between mb-4">
            <h2 className="font-display text-base font-semibold text-slate-900">Recent Automation &amp; Audit Activity</h2>
            <button
              onClick={() => onNavigate('settings')}
              className="text-xs font-medium text-blue-700 hover:text-blue-800 whitespace-nowrap"
            >
              Full Audit Log
            </button>
          </div>
          <div className="divide-y divide-slate-100">
            {data.recentActivities.map((act) => (
              <div key={act.id} className="py-3 flex items-start justify-between gap-4">
                <div className="min-w-0">
                  <p className="text-sm font-medium text-slate-900 truncate">{act.details}</p>
                  <p className="mt-0.5 text-xs text-slate-500">
                    {act.username} <span aria-hidden="true">·</span> {act.action} <span aria-hidden="true">·</span>{' '}
                    <span className="font-mono">{act.target_resource}</span>
                  </p>
                </div>
                <span className="text-xs font-mono text-slate-400 tabular-nums shrink-0">{act.created_at.slice(11, 19)}</span>
              </div>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
}

interface TopologyData {
  name: string;
  description: string;
  subnet_cidr: string;
  mode: string;
  nodes: Array<{ id: string; label: string; ip: string; type: string; x: number; y: number; status: string }>;
  links: Array<{ source: string; target: string; label: string }>;
}

export function DevicesView({
  devices,
  topology,
  userRole,
  onReload,
  onSelectDeviceForConfig,
}: {
  devices: Device[];
  topology: TopologyData | null;
  userRole: UserRole;
  onReload: () => Promise<void>;
  onSelectDeviceForConfig: (deviceId: number) => void;
}) {
  const [search, setSearch] = useState('');
  const [typeFilter, setTypeFilter] = useState('All');
  const [sortField, setSortField] = useState<'hostname' | 'ip_address' | 'status'>('hostname');
  const [sortAsc, setSortAsc] = useState(true);
  const [page, setPage] = useState(1);
  const pageSize = 6;

  const [showAdd, setShowAdd] = useState(false);
  const [hostname, setHostname] = useState('');
  const [ipAddress, setIpAddress] = useState('');
  const [deviceType, setDeviceType] = useState<'Router' | 'Switch' | 'Firewall' | 'Server'>('Router');
  const [vendor, setVendor] = useState('Cisco IOS-XE');
  const [osVersion, setOsVersion] = useState('17.9.4');
  const [location, setLocation] = useState('DC-Rack-C1');
  const [feedback, setFeedback] = useState<string | null>(null);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return devices
      .filter((d) => (typeFilter === 'All' ? true : d.device_type === typeFilter))
      .filter(
        (d) =>
          !q ||
          d.hostname.toLowerCase().includes(q) ||
          d.ip_address.includes(q) ||
          d.vendor.toLowerCase().includes(q) ||
          d.location.toLowerCase().includes(q)
      )
      .sort((a, b) => {
        const cmp = a[sortField].localeCompare(b[sortField]);
        return sortAsc ? cmp : -cmp;
      });
  }, [devices, search, typeFilter, sortField, sortAsc]);

  const totalPages = Math.max(1, Math.ceil(filtered.length / pageSize));
  const paged = filtered.slice((page - 1) * pageSize, page * pageSize);

  const toggleSort = (field: 'hostname' | 'ip_address' | 'status') => {
    if (sortField === field) setSortAsc(!sortAsc);
    else {
      setSortField(field);
      setSortAsc(true);
    }
  };

  const handleAddDevice = async (e: FormEvent) => {
    e.preventDefault();
    setFeedback(null);
    try {
      await apiRequest('/api/devices', {
        method: 'POST',
        body: JSON.stringify({
          hostname,
          ip_address: ipAddress,
          device_type: deviceType,
          vendor,
          os_version: osVersion,
          location,
        }),
      });
      setShowAdd(false);
      setHostname('');
      setIpAddress('');
      setFeedback('Device added and baseline SHA-256 snapshot captured.');
      await onReload();
    } catch (err) {
      setFeedback(err instanceof Error ? err.message : 'Failed to add device.');
    }
  };

  const handleStatusToggle = async (dev: Device) => {
    const nextStatus = dev.status === 'online' ? 'offline' : 'online';
    await apiRequest(`/api/devices/${dev.id}/status`, {
      method: 'PATCH',
      body: JSON.stringify({ status: nextStatus }),
    });
    await onReload();
  };

  const handleDelete = async (dev: Device) => {
    await apiRequest(`/api/devices/${dev.id}`, { method: 'DELETE' });
    await onReload();
  };

  const canModify = userRole === 'admin' || userRole === 'operator';

  return (
    <div className="space-y-6">
      {/* Interactive SVG Topology */}
      {topology && (
        <div className="bg-white border border-slate-200 rounded-xl p-5">
          <div className="flex flex-wrap items-center justify-between gap-4 mb-4">
            <div>
              <h2 className="font-display text-base font-semibold text-slate-900">{topology.name}</h2>
              <p className="text-xs text-slate-500">
                {topology.description} <span aria-hidden="true">·</span>{' '}
                <span className="font-mono">{topology.subnet_cidr}</span>
              </p>
            </div>
            <span className="text-xs text-slate-500 font-mono">Mode: {topology.mode}</span>
          </div>
          <div className="w-full overflow-x-auto bg-slate-50 border border-slate-200 rounded-lg p-3">
            <svg viewBox="0 0 880 300" className="w-full min-w-[680px] h-64">
              {topology.links.map((link, idx) => {
                const src = topology.nodes.find((n) => n.id === link.source);
                const dst = topology.nodes.find((n) => n.id === link.target);
                if (!src || !dst) return null;
                const isDown = src.status === 'offline' || dst.status === 'offline';
                return (
                  <g key={idx}>
                    <line
                      x1={src.x}
                      y1={src.y}
                      x2={dst.x}
                      y2={dst.y}
                      stroke={isDown ? '#DC2626' : '#94A3B8'}
                      strokeWidth={2}
                      strokeDasharray={isDown ? '5 4' : undefined}
                    />
                    <text
                      x={(src.x + dst.x) / 2}
                      y={(src.y + dst.y) / 2 - 6}
                      textAnchor="middle"
                      className="fill-slate-500 text-[10px] font-mono"
                    >
                      {link.label}
                    </text>
                  </g>
                );
              })}
              {topology.nodes.map((node) => {
                const stroke = node.status === 'online' ? '#16A34A' : node.status === 'degraded' ? '#D97706' : '#DC2626';
                return (
                  <g key={node.id} transform={`translate(${node.x - 58}, ${node.y - 24})`}>
                    <rect width="116" height="48" rx="8" fill="#FFFFFF" stroke={stroke} strokeWidth="2" />
                    <text x="58" y="19" textAnchor="middle" className="fill-slate-900 text-[11px] font-semibold">
                      {node.label}
                    </text>
                    <text x="58" y="34" textAnchor="middle" className="fill-slate-500 text-[10px] font-mono">
                      {node.ip} · {node.status}
                    </text>
                  </g>
                );
              })}
            </svg>
          </div>
        </div>
      )}

      {/* Inventory Controls */}
      <div className="bg-white border border-slate-200 rounded-xl p-5">
        <div className="flex flex-wrap items-center justify-between gap-4 mb-4">
          <div className="flex flex-wrap items-center gap-3">
            <div className="relative">
              <Search className="w-4 h-4 text-slate-400 absolute left-3 top-2.5" />
              <input
                type="text"
                value={search}
                onChange={(e) => {
                  setSearch(e.target.value);
                  setPage(1);
                }}
                placeholder="Search hostname, IP, vendor..."
                className="pl-9 pr-3 py-2 text-sm border border-slate-300 rounded-lg w-64 focus:outline-none focus:ring-2 focus:ring-blue-600"
              />
            </div>
            <div className="flex items-center gap-1 p-1 bg-slate-100 rounded-lg">
              {['All', 'Router', 'Switch', 'Firewall', 'Server'].map((t) => (
                <button
                  key={t}
                  onClick={() => {
                    setTypeFilter(t);
                    setPage(1);
                  }}
                  className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap ${
                    typeFilter === t ? 'bg-white text-slate-900 shadow-sm' : 'text-slate-600 hover:text-slate-900'
                  }`}
                >
                  {t}
                </button>
              ))}
            </div>
          </div>

          {canModify && (
            <button
              onClick={() => setShowAdd(!showAdd)}
              className="inline-flex items-center gap-2 px-4 py-2 bg-blue-700 hover:bg-blue-800 text-white text-xs font-medium rounded-lg transition-colors whitespace-nowrap"
            >
              <Plus className="w-4 h-4" />
              Register Device
            </button>
          )}
        </div>

        {feedback && <p className="mb-4 text-xs font-medium text-blue-700">{feedback}</p>}

        {showAdd && (
          <form onSubmit={handleAddDevice} className="mb-6 p-4 bg-slate-50 border border-slate-200 rounded-lg grid grid-cols-1 md:grid-cols-3 gap-3">
            <input
              type="text"
              required
              placeholder="Hostname (e.g. core-sw-02)"
              value={hostname}
              onChange={(e) => setHostname(e.target.value)}
              className="px-3 py-2 text-sm bg-white border border-slate-300 rounded-lg"
            />
            <input
              type="text"
              required
              placeholder="IPv4 (e.g. 10.10.0.15)"
              value={ipAddress}
              onChange={(e) => setIpAddress(e.target.value)}
              className="px-3 py-2 text-sm bg-white border border-slate-300 rounded-lg font-mono"
            />
            <select
              value={deviceType}
              onChange={(e) => setDeviceType(e.target.value as 'Router' | 'Switch' | 'Firewall' | 'Server')}
              className="px-3 py-2 text-sm bg-white border border-slate-300 rounded-lg"
            >
              <option value="Router">Router</option>
              <option value="Switch">Switch</option>
              <option value="Firewall">Firewall</option>
              <option value="Server">Server</option>
            </select>
            <input
              type="text"
              placeholder="Vendor"
              value={vendor}
              onChange={(e) => setVendor(e.target.value)}
              className="px-3 py-2 text-sm bg-white border border-slate-300 rounded-lg"
            />
            <input
              type="text"
              placeholder="OS Version"
              value={osVersion}
              onChange={(e) => setOsVersion(e.target.value)}
              className="px-3 py-2 text-sm bg-white border border-slate-300 rounded-lg"
            />
            <div className="flex gap-2">
              <input
                type="text"
                placeholder="Location"
                value={location}
                onChange={(e) => setLocation(e.target.value)}
                className="flex-1 px-3 py-2 text-sm bg-white border border-slate-300 rounded-lg"
              />
              <button
                type="submit"
                className="px-4 py-2 bg-blue-700 text-white text-xs font-medium rounded-lg whitespace-nowrap"
              >
                Save
              </button>
            </div>
          </form>
        )}

        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-slate-200 text-xs font-medium text-slate-500">
                <th className="py-3 pr-4">
                  <button onClick={() => toggleSort('hostname')} className="inline-flex items-center gap-1 hover:text-slate-900">
                    Hostname <ArrowUpDown className="w-3 h-3" />
                  </button>
                </th>
                <th className="py-3 pr-4">
                  <button onClick={() => toggleSort('ip_address')} className="inline-flex items-center gap-1 hover:text-slate-900">
                    IP Address <ArrowUpDown className="w-3 h-3" />
                  </button>
                </th>
                <th className="py-3 pr-4">Type &amp; Vendor</th>
                <th className="py-3 pr-4">Location</th>
                <th className="py-3 pr-4">
                  <button onClick={() => toggleSort('status')} className="inline-flex items-center gap-1 hover:text-slate-900">
                    Status <ArrowUpDown className="w-3 h-3" />
                  </button>
                </th>
                <th className="py-3 pr-4">Integrity</th>
                <th className="py-3 pr-4">Last Seen</th>
                <th className="py-3 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 text-sm">
              {paged.map((d) => {
                const drifted = d.current_hash && d.baseline_hash && d.current_hash !== d.baseline_hash;
                return (
                  <tr key={d.id} className="hover:bg-slate-50">
                    <td className="py-3 pr-4 font-medium text-slate-900">{d.hostname}</td>
                    <td className="py-3 pr-4 font-mono text-xs text-slate-700 tabular-nums">{d.ip_address}</td>
                    <td className="py-3 pr-4 text-xs text-slate-600">
                      {d.device_type} <span aria-hidden="true">·</span> {d.vendor} {d.os_version}
                    </td>
                    <td className="py-3 pr-4 text-xs text-slate-600">{d.location}</td>
                    <td className="py-3 pr-4">
                      <span
                        className={`text-xs font-semibold ${
                          d.status === 'online' ? 'text-emerald-700' : d.status === 'degraded' ? 'text-amber-700' : 'text-red-700'
                        }`}
                      >
                        {d.status === 'online' ? 'Online' : d.status === 'degraded' ? 'Degraded' : 'Offline'}
                      </span>
                    </td>
                    <td className="py-3 pr-4 text-xs">
                      <span className={drifted ? 'text-red-700 font-semibold' : 'text-slate-600'}>
                        {drifted ? 'Drift Detected' : 'Baseline Match'}
                      </span>
                    </td>
                    <td className="py-3 pr-4 font-mono text-xs text-slate-500 tabular-nums">{d.last_seen}</td>
                    <td className="py-3 text-right space-x-3 whitespace-nowrap">
                      <button
                        onClick={() => onSelectDeviceForConfig(d.id)}
                        className="text-xs font-medium text-blue-700 hover:text-blue-800"
                      >
                        Configure
                      </button>
                      {canModify && (
                        <button
                          onClick={() => handleStatusToggle(d)}
                          className="text-xs font-medium text-slate-600 hover:text-slate-900"
                        >
                          {d.status === 'online' ? 'Set Offline' : 'Bring Online'}
                        </button>
                      )}
                      {userRole === 'admin' && (
                        <button
                          onClick={() => handleDelete(d)}
                          title="Delete device"
                          className="text-red-600 hover:text-red-800 inline-flex items-center align-middle"
                        >
                          <Trash2 className="w-3.5 h-3.5" />
                        </button>
                      )}
                    </td>
                  </tr>
                );
              })}
              {paged.length === 0 && (
                <tr>
                  <td colSpan={8} className="py-8 text-center text-sm text-slate-500">
                    No managed devices match the active filter.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>

        <div className="mt-4 flex items-center justify-between text-xs text-slate-500">
          <span className="tabular-nums">
            Showing {paged.length} of {filtered.length} device(s)
          </span>
          <div className="flex items-center gap-2">
            <button
              disabled={page <= 1}
              onClick={() => setPage((p) => p - 1)}
              className="px-2.5 py-1 border border-slate-200 rounded disabled:opacity-40"
            >
              Previous
            </button>
            <span className="font-mono tabular-nums">
              {page} / {totalPages}
            </span>
            <button
              disabled={page >= totalPages}
              onClick={() => setPage((p) => p + 1)}
              className="px-2.5 py-1 border border-slate-200 rounded disabled:opacity-40"
            >
              Next
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}

export function DiscoveryView({
  userRole,
  authorizedSubnets,
  onScanComplete,
}: {
  userRole: UserRole;
  authorizedSubnets: string[];
  onScanComplete: () => Promise<void>;
}) {
  const [selectedSubnet, setSelectedSubnet] = useState(authorizedSubnets[0] || '10.10.0.0/24');
  const [customSubnet, setCustomSubnet] = useState('');
  const [authorizedConfirm, setAuthorizedConfirm] = useState(false);
  const [scanning, setScanning] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [results, setResults] = useState<Array<{ hostname: string; ip_address: string; device_type: string; status: string; action: string }>>([]);

  const canScan = userRole === 'admin' || userRole === 'operator';
  const targetCidr = customSubnet.trim() || selectedSubnet;

  const handleScan = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setScanning(true);
    try {
      const data = await apiRequest<{
        subnet: string;
        results: Array<{ hostname: string; ip_address: string; device_type: string; status: string; action: string }>;
      }>('/api/discovery/scan', {
        method: 'POST',
        body: JSON.stringify({ subnetCidr: targetCidr, authorizedConfirm }),
      });
      setResults(data.results);
      await onScanComplete();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Discovery scan failed.');
    } finally {
      setScanning(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="bg-white border border-slate-200 rounded-xl p-6">
        <div className="flex items-start justify-between gap-4">
          <div>
            <h2 className="font-display text-lg font-semibold text-slate-900">Authorized Network Device Discovery</h2>
            <p className="mt-1 text-sm text-slate-600">
              Probes explicitly allowlisted test subnets using lightweight simulated Python discovery to register routers, switches, firewalls, and servers.
            </p>
          </div>
          <Radar className="w-6 h-6 text-blue-700 shrink-0" />
        </div>

        <form onSubmit={handleScan} className="mt-6 space-y-4">
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <div>
              <label className="block text-xs font-medium text-slate-700 mb-1">Allowlisted Test Subnet</label>
              <select
                value={selectedSubnet}
                onChange={(e) => {
                  setSelectedSubnet(e.target.value);
                  setCustomSubnet('');
                }}
                className="w-full px-3 py-2 text-sm border border-slate-300 rounded-lg bg-white font-mono"
              >
                {(authorizedSubnets.length ? authorizedSubnets : ['10.10.0.0/24', '192.168.50.0/24', '172.16.20.0/24']).map((s) => (
                  <option key={s} value={s}>
                    {s}
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-700 mb-1">Or Test Subnet Override (Must be Allowlisted)</label>
              <input
                type="text"
                value={customSubnet}
                onChange={(e) => setCustomSubnet(e.target.value)}
                placeholder="e.g. 192.168.50.0/24"
                className="w-full px-3 py-2 text-sm border border-slate-300 rounded-lg font-mono"
              />
            </div>
          </div>

          <label className="flex items-start gap-2.5 text-xs text-slate-700 cursor-pointer">
            <input
              type="checkbox"
              checked={authorizedConfirm}
              onChange={(e) => setAuthorizedConfirm(e.target.checked)}
              className="mt-0.5 rounded border-slate-300 text-blue-700 focus:ring-blue-600"
            />
            <span>
              I confirm that subnet <span className="font-mono font-semibold">{targetCidr}</span> is an authorized lab/test network segment and I have permission to run active discovery probes.
            </span>
          </label>

          {error && <div className="p-3 bg-red-50 border border-red-200 rounded-lg text-xs text-red-700 font-medium">{error}</div>}

          <button
            type="submit"
            disabled={!canScan || scanning || !authorizedConfirm}
            className="px-5 py-2.5 bg-blue-700 hover:bg-blue-800 text-white text-xs font-medium rounded-lg transition-colors whitespace-nowrap disabled:opacity-50"
          >
            {scanning ? 'Running Authorized Discovery...' : 'Start Authorized Subnet Scan'}
          </button>
          {!canScan && <p className="text-xs text-slate-500">Auditor accounts have read-only access and cannot initiate network scans.</p>}
        </form>
      </div>

      {results.length > 0 && (
        <div className="bg-white border border-slate-200 rounded-xl p-6">
          <h3 className="font-display text-base font-semibold text-slate-900 mb-4">Discovery Results ({targetCidr})</h3>
          <table className="w-full text-left border-collapse text-sm">
            <thead>
              <tr className="border-b border-slate-200 text-xs text-slate-500">
                <th className="py-2.5 pr-4">Hostname</th>
                <th className="py-2.5 pr-4">IP Address</th>
                <th className="py-2.5 pr-4">Type</th>
                <th className="py-2.5 pr-4">Reachability</th>
                <th className="py-2.5">Inventory Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {results.map((r) => (
                <tr key={r.ip_address}>
                  <td className="py-2.5 pr-4 font-medium text-slate-900">{r.hostname}</td>
                  <td className="py-2.5 pr-4 font-mono text-xs text-slate-700 tabular-nums">{r.ip_address}</td>
                  <td className="py-2.5 pr-4 text-xs text-slate-600">{r.device_type}</td>
                  <td className="py-2.5 pr-4 text-xs font-semibold">
                    <span className={r.status === 'online' ? 'text-emerald-700' : r.status === 'degraded' ? 'text-amber-700' : 'text-red-700'}>
                      {r.status}
                    </span>
                  </td>
                  <td className="py-2.5 text-xs text-slate-600">{r.action === 'discovered' ? 'Newly Registered' : 'Last-Seen Updated'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
