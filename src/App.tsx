import { useCallback, useEffect, useState } from 'react';
import {
  Activity,
  Bell,
  FileCheck2,
  FileSpreadsheet,
  HardDriveDownload,
  LayoutDashboard,
  LogOut,
  Menu,
  Radar,
  Server,
  Settings,
  ShieldAlert,
  ShieldCheck,
  Sliders,
  X,
} from 'lucide-react';
import { apiRequest, setSessionCredentials } from './api';
import { AuthViews } from './components/AuthViews';
import { DashboardView, DevicesView, DiscoveryView } from './components/DashboardAndNetworkViews';
import {
  BackupsView,
  ChangeDetectionView,
  ConfigManagementView,
  FirewallAuditingView,
} from './components/ConfigAndSecurityViews';
import { AlertsView, MonitoringView, ReportsView, SettingsView } from './components/MonitoringAndAdminViews';
import type { AuthUser, DashboardPayload, Device, PageKey } from './types';

interface TopologyState {
  name: string;
  description: string;
  subnet_cidr: string;
  mode: string;
  nodes: Array<{ id: string; label: string; ip: string; type: string; x: number; y: number; status: string }>;
  links: Array<{ source: string; target: string; label: string }>;
}

const NAV_ITEMS: Array<{ key: PageKey; label: string; icon: typeof LayoutDashboard }> = [
  { key: 'dashboard', label: 'Dashboard', icon: LayoutDashboard },
  { key: 'devices', label: 'Network Devices', icon: Server },
  { key: 'discovery', label: 'Device Discovery', icon: Radar },
  { key: 'config', label: 'Configuration Management', icon: Sliders },
  { key: 'backups', label: 'Configuration Backups', icon: HardDriveDownload },
  { key: 'changes', label: 'Change Detection', icon: FileCheck2 },
  { key: 'firewall', label: 'Firewall Auditing', icon: ShieldAlert },
  { key: 'monitoring', label: 'Network Monitoring', icon: Activity },
  { key: 'alerts', label: 'Security Alerts', icon: Bell },
  { key: 'reports', label: 'Reports', icon: FileSpreadsheet },
  { key: 'settings', label: 'System Settings', icon: Settings },
];

export default function App() {
  const [authStatus, setAuthStatus] = useState<{ initialized: boolean; requiresSetupPasscode: boolean } | null>(null);
  const [user, setUser] = useState<AuthUser | null>(null);
  const [activePage, setActivePage] = useState<PageKey>('dashboard');
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  const [dashboardData, setDashboardData] = useState<DashboardPayload | null>(null);
  const [devices, setDevices] = useState<Device[]>([]);
  const [topology, setTopology] = useState<TopologyState | null>(null);
  const [authorizedSubnets, setAuthorizedSubnets] = useState<string[]>(['10.10.0.0/24', '192.168.50.0/24', '172.16.20.0/24']);
  const [selectedDeviceForConfig, setSelectedDeviceForConfig] = useState<number | null>(null);

  useEffect(() => {
    apiRequest<{ initialized: boolean; requiresSetupPasscode: boolean }>('/api/auth/status')
      .then((res) => setAuthStatus(res))
      .catch(() => setAuthStatus({ initialized: true, requiresSetupPasscode: false }));
  }, []);

  const loadWorkspaceData = useCallback(async () => {
    const [dashRes, devRes, topoRes, setRes] = await Promise.all([
      apiRequest<DashboardPayload>('/api/dashboard'),
      apiRequest<{ devices: Device[] }>('/api/devices'),
      apiRequest<{ topology: TopologyState | null }>('/api/topology'),
      apiRequest<{ settings: Record<string, string> }>('/api/settings'),
    ]);
    setDashboardData(dashRes);
    setDevices(devRes.devices);
    setTopology(topoRes.topology);
    const subnetList = (setRes.settings.authorized_subnets || '')
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);
    if (subnetList.length > 0) setAuthorizedSubnets(subnetList);
  }, []);

  useEffect(() => {
    if (user) {
      loadWorkspaceData().catch(() => {});
    }
  }, [user, loadWorkspaceData]);

  const handleLogout = () => {
    setSessionCredentials(null, null);
    setUser(null);
    setDashboardData(null);
    setDevices([]);
    apiRequest<{ initialized: boolean; requiresSetupPasscode: boolean }>('/api/auth/status')
      .then((res) => setAuthStatus(res))
      .catch(() => {});
  };

  if (!authStatus) {
    return (
      <div className="min-h-screen bg-slate-50 flex items-center justify-center text-sm text-slate-600">
        Loading NetGuard Enterprise Console...
      </div>
    );
  }

  if (!user) {
    return (
      <AuthViews
        initialized={authStatus.initialized}
        requiresSetupPasscode={authStatus.requiresSetupPasscode}
        onAuthenticated={(u) => {
          setUser(u);
          setActivePage('dashboard');
        }}
      />
    );
  }

  const activeNav = NAV_ITEMS.find((n) => n.key === activePage) || NAV_ITEMS[0];
  const openAlertCount = dashboardData?.posture.openAlerts ?? 0;

  return (
    <div className="min-h-screen bg-slate-50 flex">
      {/* Desktop Sidebar */}
      <aside className="hidden lg:flex lg:w-64 lg:flex-col bg-slate-900 text-slate-200 shrink-0">
        <div className="h-16 px-5 flex items-center gap-2.5 border-b border-slate-800">
          <ShieldCheck className="w-5 h-5 text-blue-400 shrink-0" />
          <span className="font-display text-base font-semibold text-white whitespace-nowrap">NetGuard</span>
        </div>

        <nav className="flex-1 px-3 py-4 space-y-1 overflow-y-auto">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const active = activePage === item.key;
            return (
              <button
                key={item.key}
                onClick={() => setActivePage(item.key)}
                className={`w-full flex items-center justify-between gap-2.5 px-3 py-2.5 rounded-lg text-xs font-medium transition-colors whitespace-nowrap ${
                  active ? 'bg-blue-700 text-white' : 'text-slate-300 hover:bg-slate-800 hover:text-white'
                }`}
              >
                <span className="flex items-center gap-2.5 truncate">
                  <Icon className="w-4 h-4 shrink-0" />
                  <span className="truncate">{item.label}</span>
                </span>
                {item.key === 'alerts' && openAlertCount > 0 && (
                  <span className="font-mono text-[11px] text-amber-300 tabular-nums">{openAlertCount}</span>
                )}
              </button>
            );
          })}
        </nav>

        <div className="p-4 border-t border-slate-800 text-xs">
          <p className="font-medium text-white truncate">{user.fullName}</p>
          <p className="text-slate-400 mt-0.5 truncate">
            {user.username} <span aria-hidden="true">·</span> {user.role}
          </p>
          <button
            onClick={handleLogout}
            className="mt-3 w-full inline-flex items-center justify-center gap-1.5 py-2 px-3 bg-slate-800 hover:bg-slate-700 text-slate-200 rounded-lg text-xs font-medium transition-colors"
          >
            <LogOut className="w-3.5 h-3.5" />
            Sign Out
          </button>
        </div>
      </aside>

      {/* Mobile Drawer */}
      {mobileMenuOpen && (
        <div className="fixed inset-0 z-50 lg:hidden flex">
          <div className="fixed inset-0 bg-slate-900/60" onClick={() => setMobileMenuOpen(false)} />
          <aside className="relative w-64 max-w-[80vw] bg-slate-900 text-slate-200 flex flex-col z-10">
            <div className="h-16 px-5 flex items-center justify-between border-b border-slate-800">
              <div className="flex items-center gap-2">
                <ShieldCheck className="w-5 h-5 text-blue-400" />
                <span className="font-display text-base font-semibold text-white">NetGuard</span>
              </div>
              <button onClick={() => setMobileMenuOpen(false)} className="text-slate-400 hover:text-white">
                <X className="w-5 h-5" />
              </button>
            </div>
            <nav className="flex-1 px-3 py-4 space-y-1 overflow-y-auto">
              {NAV_ITEMS.map((item) => {
                const Icon = item.icon;
                const active = activePage === item.key;
                return (
                  <button
                    key={item.key}
                    onClick={() => {
                      setActivePage(item.key);
                      setMobileMenuOpen(false);
                    }}
                    className={`w-full flex items-center gap-2.5 px-3 py-2.5 rounded-lg text-xs font-medium whitespace-nowrap ${
                      active ? 'bg-blue-700 text-white' : 'text-slate-300 hover:bg-slate-800'
                    }`}
                  >
                    <Icon className="w-4 h-4 shrink-0" />
                    <span>{item.label}</span>
                  </button>
                );
              })}
            </nav>
            <div className="p-4 border-t border-slate-800">
              <button
                onClick={handleLogout}
                className="w-full py-2 px-3 bg-slate-800 text-slate-200 rounded-lg text-xs font-medium"
              >
                Sign Out ({user.username})
              </button>
            </div>
          </aside>
        </div>
      )}

      {/* Main Content Area */}
      <div className="flex-1 flex flex-col min-w-0">
        <header className="h-16 bg-white border-b border-slate-200 px-6 flex items-center justify-between gap-4 shrink-0">
          <div className="flex items-center gap-3 min-w-0">
            <button
              onClick={() => setMobileMenuOpen(true)}
              className="lg:hidden p-2 -ml-2 text-slate-600 hover:text-slate-900"
              aria-label="Open navigation"
            >
              <Menu className="w-5 h-5" />
            </button>
            <div className="flex items-center gap-2 text-sm truncate">
              <span className="text-slate-500">NetGuard</span>
              <span className="text-slate-300">/</span>
              <h1 className="font-display font-semibold text-slate-900 truncate">{activeNav.label}</h1>
            </div>
          </div>

          <div className="flex items-center gap-4 shrink-0">
            <span className="hidden sm:inline text-xs text-slate-500">
              {user.username} <span aria-hidden="true">·</span> {user.role}
            </span>
            <button
              onClick={() => setActivePage('reports')}
              className="px-3.5 py-2 bg-blue-700 hover:bg-blue-800 text-white text-xs font-medium rounded-lg transition-colors whitespace-nowrap shrink-0"
            >
              Generate Audit Report
            </button>
          </div>
        </header>

        <main className="flex-1 p-6 max-w-[1440px] w-full mx-auto">
          {activePage === 'dashboard' && (
            <DashboardView
              data={dashboardData}
              onNavigate={setActivePage}
              onRefresh={() => {
                loadWorkspaceData().catch(() => {});
              }}
            />
          )}
          {activePage === 'devices' && (
            <DevicesView
              devices={devices}
              topology={topology}
              userRole={user.role}
              onReload={loadWorkspaceData}
              onSelectDeviceForConfig={(id) => {
                setSelectedDeviceForConfig(id);
                setActivePage('config');
              }}
            />
          )}
          {activePage === 'discovery' && (
            <DiscoveryView userRole={user.role} authorizedSubnets={authorizedSubnets} onScanComplete={loadWorkspaceData} />
          )}
          {activePage === 'config' && (
            <ConfigManagementView
              devices={devices}
              selectedDeviceId={selectedDeviceForConfig}
              userRole={user.role}
              onDeployed={loadWorkspaceData}
            />
          )}
          {activePage === 'backups' && <BackupsView devices={devices} userRole={user.role} onAction={loadWorkspaceData} />}
          {activePage === 'changes' && <ChangeDetectionView devices={devices} userRole={user.role} onAction={loadWorkspaceData} />}
          {activePage === 'firewall' && <FirewallAuditingView devices={devices} userRole={user.role} onAudited={loadWorkspaceData} />}
          {activePage === 'monitoring' && <MonitoringView userRole={user.role} onTrafficChanged={loadWorkspaceData} />}
          {activePage === 'alerts' && <AlertsView userRole={user.role} onChanged={loadWorkspaceData} />}
          {activePage === 'reports' && <ReportsView />}
          {activePage === 'settings' && <SettingsView userRole={user.role} />}
        </main>
      </div>
    </div>
  );
}
