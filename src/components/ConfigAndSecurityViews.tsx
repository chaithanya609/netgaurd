import { useEffect, useState, type FormEvent } from 'react';
import { Terminal, CheckCircle2, AlertTriangle, RotateCcw, ShieldAlert, Plus, Trash2, GitCompare } from 'lucide-react';
import { apiRequest } from '../api';
import type {
  ConfigBackup,
  ConfigChange,
  ConfigTemplateMeta,
  Device,
  DeviceConfig,
  DiffLine,
  FirewallFinding,
  FirewallRule,
  UserRole,
} from '../types';

export function ConfigManagementView({
  devices,
  selectedDeviceId,
  userRole,
  onDeployed,
}: {
  devices: Device[];
  selectedDeviceId: number | null;
  userRole: UserRole;
  onDeployed: () => Promise<void>;
}) {
  const [deviceId, setDeviceId] = useState<number>(selectedDeviceId || devices[0]?.id || 1);
  const [templates, setTemplates] = useState<ConfigTemplateMeta[]>([]);
  const [selectedTplId, setSelectedTplId] = useState<string>('vlan_trunk');
  const [tplParams, setTplParams] = useState<Record<string, string>>({});
  const [configText, setConfigText] = useState('');
  const [currentCfg, setCurrentCfg] = useState<DeviceConfig | null>(null);
  const [setAsBaseline, setSetAsBaseline] = useState(true);
  const [confirmDeploy, setConfirmDeploy] = useState(false);
  const [validation, setValidation] = useState<{ valid: boolean; errors: string[]; warnings: string[] } | null>(null);
  const [playbookLog, setPlaybookLog] = useState<string[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [deploying, setDeploying] = useState(false);

  useEffect(() => {
    if (selectedDeviceId) setDeviceId(selectedDeviceId);
  }, [selectedDeviceId]);

  useEffect(() => {
    apiRequest<{ templates: ConfigTemplateMeta[] }>('/api/configs/templates')
      .then((res) => {
        setTemplates(res.templates);
        if (res.templates.length > 0) {
          const first = res.templates[0];
          setSelectedTplId(first.id);
          const defaults: Record<string, string> = {};
          first.fields.forEach((f) => {
            defaults[f.key] = f.defaultValue;
          });
          setTplParams(defaults);
        }
      })
      .catch(() => {});
  }, []);

  useEffect(() => {
    if (!deviceId) return;
    apiRequest<{ current: DeviceConfig | null }>(`/api/configs/${deviceId}`)
      .then((res) => {
        setCurrentCfg(res.current);
        if (res.current && !configText) {
          setConfigText(res.current.config_text);
        }
      })
      .catch(() => {});
  }, [deviceId]);

  const activeTpl = templates.find((t) => t.id === selectedTplId);

  const handleSelectTemplate = (id: string) => {
    setSelectedTplId(id);
    const tpl = templates.find((t) => t.id === id);
    if (tpl) {
      const defaults: Record<string, string> = {};
      tpl.fields.forEach((f) => {
        defaults[f.key] = f.defaultValue;
      });
      setTplParams(defaults);
    }
  };

  const handleRenderTemplate = async () => {
    setError(null);
    const res = await apiRequest<{ rendered: string; validation: { valid: boolean; errors: string[]; warnings: string[] } }>('/api/configs/render', {
      method: 'POST',
      body: JSON.stringify({ templateId: selectedTplId, params: tplParams }),
    });
    setConfigText(res.rendered);
    setValidation(res.validation);
  };

  const handleValidate = async () => {
    setError(null);
    const res = await apiRequest<{ validation: { valid: boolean; errors: string[]; warnings: string[] } }>('/api/configs/validate', {
      method: 'POST',
      body: JSON.stringify({ configText }),
    });
    setValidation(res.validation);
  };

  const handleDeploy = async () => {
    setError(null);
    setDeploying(true);
    try {
      const res = await apiRequest<{ ok: boolean; version: number; newHash: string; playbookLog: string[] }>('/api/configs/deploy', {
        method: 'POST',
        body: JSON.stringify({
          deviceId,
          configText,
          templateName: activeTpl?.name || 'Custom Configuration',
          setAsBaseline,
          confirmed: true,
        }),
      });
      setPlaybookLog(res.playbookLog);
      setConfirmDeploy(false);
      await onDeployed();
      const updated = await apiRequest<{ current: DeviceConfig | null }>(`/api/configs/${deviceId}`);
      setCurrentCfg(updated.current);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Deployment failed.');
    } finally {
      setDeploying(false);
    }
  };

  const canDeploy = userRole === 'admin' || userRole === 'operator';
  const targetDevice = devices.find((d) => d.id === deviceId);

  return (
    <div className="space-y-6">
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        {/* Left: Device & Template Parameters */}
        <div className="lg:col-span-5 bg-white border border-slate-200 rounded-xl p-5 space-y-4">
          <div>
            <h2 className="font-display text-base font-semibold text-slate-900">Template &amp; Target Selection</h2>
            <p className="text-xs text-slate-500">Render validated network configurations and push via simulated SSH/Ansible.</p>
          </div>

          <div>
            <label className="block text-xs font-medium text-slate-700 mb-1">Target Network Device</label>
            <select
              value={deviceId}
              onChange={(e) => {
                setDeviceId(Number(e.target.value));
                setConfigText('');
                setPlaybookLog([]);
              }}
              className="w-full px-3 py-2 text-sm border border-slate-300 rounded-lg bg-white"
            >
              {devices.map((d) => (
                <option key={d.id} value={d.id}>
                  {d.hostname} ({d.ip_address}) · {d.device_type} · {d.status}
                </option>
              ))}
            </select>
          </div>

          <div>
            <label className="block text-xs font-medium text-slate-700 mb-1">Configuration Template</label>
            <select
              value={selectedTplId}
              onChange={(e) => handleSelectTemplate(e.target.value)}
              className="w-full px-3 py-2 text-sm border border-slate-300 rounded-lg bg-white"
            >
              {templates.map((t) => (
                <option key={t.id} value={t.id}>
                  [{t.category}] {t.name}
                </option>
              ))}
            </select>
            {activeTpl && <p className="mt-1.5 text-xs text-slate-500">{activeTpl.description}</p>}
          </div>

          {activeTpl && (
            <div className="space-y-3 pt-2 border-t border-slate-100">
              {activeTpl.fields.map((f) => (
                <div key={f.key}>
                  <label className="block text-xs font-medium text-slate-700 mb-1">{f.label}</label>
                  <input
                    type="text"
                    value={tplParams[f.key] ?? f.defaultValue}
                    onChange={(e) => setTplParams({ ...tplParams, [f.key]: e.target.value })}
                    placeholder={f.placeholder}
                    className="w-full px-3 py-1.5 text-sm border border-slate-300 rounded-lg font-mono"
                  />
                </div>
              ))}
              <button
                type="button"
                onClick={handleRenderTemplate}
                className="w-full py-2 px-4 bg-slate-900 hover:bg-slate-800 text-white text-xs font-medium rounded-lg transition-colors whitespace-nowrap"
              >
                Generate Candidate Configuration
              </button>
            </div>
          )}

          {currentCfg && (
            <div className="pt-3 border-t border-slate-100 text-xs text-slate-500 space-y-1">
              <p>
                Active Version: <span className="font-mono text-slate-900">v{currentCfg.version}</span> ({currentCfg.template_name})
              </p>
              <p className="truncate">
                Active SHA-256: <span className="font-mono text-slate-700">{currentCfg.config_hash}</span>
              </p>
            </div>
          )}
        </div>

        {/* Right: Candidate Config Editor & Playbook Deployment */}
        <div className="lg:col-span-7 bg-white border border-slate-200 rounded-xl p-5 flex flex-col justify-between space-y-4">
          <div className="space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h2 className="font-display text-base font-semibold text-slate-900">
                Candidate Configuration Editor {targetDevice ? `— ${targetDevice.hostname}` : ''}
              </h2>
              <button
                type="button"
                onClick={handleValidate}
                className="px-3 py-1.5 text-xs font-medium border border-slate-300 rounded-lg hover:bg-slate-50 whitespace-nowrap"
              >
                Run Policy Validation
              </button>
            </div>

            <textarea
              rows={13}
              value={configText}
              onChange={(e) => setConfigText(e.target.value)}
              className="w-full p-3 text-xs font-mono bg-slate-950 text-slate-100 rounded-lg border border-slate-800 focus:outline-none focus:ring-2 focus:ring-blue-600"
              placeholder="Select a template or enter network CLI configuration..."
            />

            {validation && (
              <div className={`p-3 rounded-lg border text-xs ${validation.valid ? 'bg-emerald-50 border-emerald-200 text-emerald-800' : 'bg-red-50 border-red-200 text-red-800'}`}>
                <p className="font-semibold flex items-center gap-1.5">
                  {validation.valid ? <CheckCircle2 className="w-4 h-4" /> : <AlertTriangle className="w-4 h-4" />}
                  {validation.valid ? 'Policy Validation Passed' : 'Policy Validation Failed'}
                </p>
                {validation.errors.map((err, i) => (
                  <p key={i} className="mt-1">
                    Error: {err}
                  </p>
                ))}
                {validation.warnings.map((w, i) => (
                  <p key={i} className="mt-1 text-amber-800">
                    Warning: {w}
                  </p>
                ))}
              </div>
            )}

            {error && <div className="p-3 bg-red-50 border border-red-200 rounded-lg text-xs text-red-700 font-medium">{error}</div>}
          </div>

          <div className="pt-3 border-t border-slate-100 flex flex-wrap items-center justify-between gap-3">
            <label className="flex items-center gap-2 text-xs text-slate-700 cursor-pointer">
              <input
                type="checkbox"
                checked={setAsBaseline}
                onChange={(e) => setSetAsBaseline(e.target.checked)}
                className="rounded border-slate-300 text-blue-700"
              />
              Update SHA-256 Golden Baseline after deployment
            </label>

            {canDeploy && (
              <button
                type="button"
                onClick={() => setConfirmDeploy(true)}
                className="px-4 py-2 bg-blue-700 hover:bg-blue-800 text-white text-xs font-medium rounded-lg transition-colors whitespace-nowrap"
              >
                Deploy via Ansible / SSH
              </button>
            )}
          </div>

          {confirmDeploy && (
            <div className="p-4 bg-slate-50 border border-slate-300 rounded-lg flex flex-wrap items-center justify-between gap-3">
              <p className="text-xs text-slate-700 font-medium">
                Confirm authorized deployment to <span className="font-mono font-semibold">{targetDevice?.hostname}</span>? A pre-change backup will be captured automatically.
              </p>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={() => setConfirmDeploy(false)}
                  className="px-3 py-1.5 text-xs border border-slate-300 bg-white rounded-lg"
                >
                  Cancel
                </button>
                <button
                  type="button"
                  disabled={deploying}
                  onClick={handleDeploy}
                  className="px-4 py-1.5 text-xs font-medium bg-blue-700 text-white rounded-lg disabled:opacity-50"
                >
                  {deploying ? 'Executing Playbook...' : 'Confirm & Execute'}
                </button>
              </div>
            </div>
          )}
        </div>
      </div>

      {playbookLog.length > 0 && (
        <div className="bg-slate-950 border border-slate-800 rounded-xl p-5 text-slate-100">
          <div className="flex items-center gap-2 text-xs font-medium text-blue-400 mb-3">
            <Terminal className="w-4 h-4" />
            <span>Ansible Playbook Execution Output</span>
          </div>
          <pre className="text-xs font-mono leading-relaxed overflow-x-auto whitespace-pre-wrap">{playbookLog.join('\n')}</pre>
        </div>
      )}
    </div>
  );
}

export function BackupsView({
  devices,
  userRole,
  onAction,
}: {
  devices: Device[];
  userRole: UserRole;
  onAction: () => Promise<void>;
}) {
  const [backups, setBackups] = useState<ConfigBackup[]>([]);
  const [selectedDeviceId, setSelectedDeviceId] = useState<number>(devices[0]?.id || 1);
  const [label, setLabel] = useState('');
  const [leftId, setLeftId] = useState<number | ''>('');
  const [rightId, setRightId] = useState<number | ''>('');
  const [diffLines, setDiffLines] = useState<DiffLine[] | null>(null);
  const [diffSummary, setDiffSummary] = useState('');
  const [restoreTarget, setRestoreTarget] = useState<ConfigBackup | null>(null);
  const [feedback, setFeedback] = useState<string | null>(null);

  const loadBackups = async () => {
    const res = await apiRequest<{ backups: ConfigBackup[] }>('/api/backups');
    setBackups(res.backups);
  };

  useEffect(() => {
    loadBackups().catch(() => {});
  }, []);

  const handleCreateBackup = async (e: FormEvent) => {
    e.preventDefault();
    setFeedback(null);
    await apiRequest('/api/backups', {
      method: 'POST',
      body: JSON.stringify({ deviceId: selectedDeviceId, label }),
    });
    setLabel('');
    setFeedback('Configuration snapshot created and SHA-256 verified.');
    await loadBackups();
    await onAction();
  };

  const handleVerify = async (id: number) => {
    const res = await apiRequest<{ valid: boolean; storedHash: string }>(`/api/backups/${id}/verify`, { method: 'POST' });
    setFeedback(res.valid ? `Backup #${id} integrity verified (SHA-256 matches).` : `WARNING: Backup #${id} checksum mismatch!`);
    await loadBackups();
  };

  const handleCompare = async () => {
    if (!leftId || !rightId) return;
    const res = await apiRequest<{ diff: { lines: DiffLine[]; summary: string } }>(`/api/backups/compare?leftId=${leftId}&rightId=${rightId}`);
    setDiffLines(res.diff.lines);
    setDiffSummary(res.diff.summary);
  };

  const handleConfirmRestore = async () => {
    if (!restoreTarget) return;
    await apiRequest(`/api/backups/${restoreTarget.id}/restore`, {
      method: 'POST',
      body: JSON.stringify({ confirmed: true }),
    });
    setFeedback(`Restored configuration "${restoreTarget.backup_label}" onto ${restoreTarget.hostname}.`);
    setRestoreTarget(null);
    await loadBackups();
    await onAction();
  };

  const canModify = userRole === 'admin' || userRole === 'operator';

  return (
    <div className="space-y-6">
      {/* Manual Backup & Version Comparison */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="bg-white border border-slate-200 rounded-xl p-5">
          <h2 className="font-display text-base font-semibold text-slate-900">Capture Manual Configuration Backup</h2>
          <p className="text-xs text-slate-500 mt-0.5">Stores immutable configuration text alongside SHA-256 digest.</p>
          <form onSubmit={handleCreateBackup} className="mt-4 flex flex-wrap gap-3">
            <select
              value={selectedDeviceId}
              onChange={(e) => setSelectedDeviceId(Number(e.target.value))}
              className="px-3 py-2 text-sm border border-slate-300 rounded-lg bg-white"
            >
              {devices.map((d) => (
                <option key={d.id} value={d.id}>
                  {d.hostname} ({d.ip_address})
                </option>
              ))}
            </select>
            <input
              type="text"
              value={label}
              onChange={(e) => setLabel(e.target.value)}
              placeholder="Backup label (e.g. Pre-Maintenance)"
              className="flex-1 min-w-[180px] px-3 py-2 text-sm border border-slate-300 rounded-lg"
            />
            {canModify && (
              <button type="submit" className="px-4 py-2 bg-blue-700 hover:bg-blue-800 text-white text-xs font-medium rounded-lg whitespace-nowrap">
                Create Snapshot
              </button>
            )}
          </form>
        </div>

        <div className="bg-white border border-slate-200 rounded-xl p-5">
          <h2 className="font-display text-base font-semibold text-slate-900">Compare Backup Versions</h2>
          <p className="text-xs text-slate-500 mt-0.5">Select any two snapshots to inspect line-by-line configuration diffs.</p>
          <div className="mt-4 flex flex-wrap gap-3">
            <select
              value={leftId}
              onChange={(e) => setLeftId(e.target.value ? Number(e.target.value) : '')}
              className="flex-1 min-w-[150px] px-3 py-2 text-xs border border-slate-300 rounded-lg bg-white"
            >
              <option value="">Baseline / Older Backup</option>
              {backups.map((b) => (
                <option key={b.id} value={b.id}>
                  #{b.id} · {b.hostname} · {b.backup_label}
                </option>
              ))}
            </select>
            <select
              value={rightId}
              onChange={(e) => setRightId(e.target.value ? Number(e.target.value) : '')}
              className="flex-1 min-w-[150px] px-3 py-2 text-xs border border-slate-300 rounded-lg bg-white"
            >
              <option value="">Target / Newer Backup</option>
              {backups.map((b) => (
                <option key={b.id} value={b.id}>
                  #{b.id} · {b.hostname} · {b.backup_label}
                </option>
              ))}
            </select>
            <button
              type="button"
              disabled={!leftId || !rightId}
              onClick={handleCompare}
              className="inline-flex items-center gap-1.5 px-4 py-2 bg-slate-900 hover:bg-slate-800 text-white text-xs font-medium rounded-lg disabled:opacity-40 whitespace-nowrap"
            >
              <GitCompare className="w-3.5 h-3.5" />
              Compare
            </button>
          </div>
        </div>
      </div>

      {feedback && <p className="text-xs font-medium text-blue-700">{feedback}</p>}

      {restoreTarget && (
        <div className="p-4 bg-amber-50 border border-amber-200 rounded-xl flex flex-wrap items-center justify-between gap-3">
          <p className="text-xs text-amber-900 font-medium">
            Confirm restoring snapshot <span className="font-semibold">"{restoreTarget.backup_label}"</span> onto{' '}
            <span className="font-mono font-semibold">{restoreTarget.hostname}</span>? Current state will be backed up first.
          </p>
          <div className="flex gap-2">
            <button onClick={() => setRestoreTarget(null)} className="px-3 py-1.5 text-xs bg-white border border-slate-300 rounded-lg">
              Cancel
            </button>
            <button onClick={handleConfirmRestore} className="px-4 py-1.5 text-xs font-medium bg-blue-700 text-white rounded-lg">
              Confirm Restore
            </button>
          </div>
        </div>
      )}

      {diffLines && (
        <div className="bg-white border border-slate-200 rounded-xl p-5">
          <div className="flex items-center justify-between mb-3">
            <h3 className="font-display text-sm font-semibold text-slate-900">Configuration Comparison ({diffSummary})</h3>
            <button onClick={() => setDiffLines(null)} className="text-xs text-slate-500 hover:text-slate-900">
              Close Diff
            </button>
          </div>
          <div className="bg-slate-950 rounded-lg p-4 font-mono text-xs overflow-x-auto max-h-72 overflow-y-auto">
            {diffLines.map((line, i) => (
              <div
                key={i}
                className={
                  line.type === 'added'
                    ? 'bg-emerald-950/60 text-emerald-300 px-2'
                    : line.type === 'removed'
                      ? 'bg-red-950/60 text-red-300 px-2'
                      : 'text-slate-300 px-2'
                }
              >
                <span className="inline-block w-6 text-slate-500 select-none">{line.type === 'added' ? '+' : line.type === 'removed' ? '-' : ' '}</span>
                {line.content}
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Backup History Table */}
      <div className="bg-white border border-slate-200 rounded-xl p-5 overflow-x-auto">
        <h2 className="font-display text-base font-semibold text-slate-900 mb-4">Timestamped Backup Repository</h2>
        <table className="w-full text-left border-collapse text-sm">
          <thead>
            <tr className="border-b border-slate-200 text-xs text-slate-500">
              <th className="py-2.5 pr-4">Device</th>
              <th className="py-2.5 pr-4">Backup Label</th>
              <th className="py-2.5 pr-4">Type</th>
              <th className="py-2.5 pr-4">SHA-256 Digest</th>
              <th className="py-2.5 pr-4">Integrity</th>
              <th className="py-2.5 pr-4">Created</th>
              <th className="py-2.5 text-right">Actions</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100">
            {backups.map((b) => (
              <tr key={b.id} className="hover:bg-slate-50">
                <td className="py-2.5 pr-4 font-medium text-slate-900">{b.hostname}</td>
                <td className="py-2.5 pr-4 text-xs text-slate-700">{b.backup_label}</td>
                <td className="py-2.5 pr-4 text-xs text-slate-500">{b.backup_type}</td>
                <td className="py-2.5 pr-4 font-mono text-xs text-slate-600 tabular-nums">{b.config_hash.slice(0, 16)}...</td>
                <td className="py-2.5 pr-4 text-xs font-semibold">
                  <span className={b.integrity_verified ? 'text-emerald-700' : 'text-red-700'}>
                    {b.integrity_verified ? 'Verified' : 'Corrupted'}
                  </span>
                </td>
                <td className="py-2.5 pr-4 font-mono text-xs text-slate-500 tabular-nums">{b.created_at}</td>
                <td className="py-2.5 text-right space-x-3 whitespace-nowrap">
                  <button onClick={() => handleVerify(b.id)} className="text-xs font-medium text-slate-600 hover:text-slate-900">
                    Verify SHA-256
                  </button>
                  {canModify && (
                    <button onClick={() => setRestoreTarget(b)} className="text-xs font-medium text-blue-700 hover:text-blue-800">
                      Restore
                    </button>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}

export function ChangeDetectionView({
  devices,
  userRole,
  onAction,
}: {
  devices: Device[];
  userRole: UserRole;
  onAction: () => Promise<void>;
}) {
  const [changes, setChanges] = useState<ConfigChange[]>([]);
  const [selectedDeviceId, setSelectedDeviceId] = useState<number>(devices[0]?.id || 1);
  const [confirmSimulate, setConfirmSimulate] = useState(false);
  const [inspectChange, setInspectChange] = useState<ConfigChange | null>(null);
  const [scanResults, setScanResults] = useState<Array<{ hostname: string; status: string; baselineHash: string; currentHash: string }>>([]);

  const loadChanges = async () => {
    const res = await apiRequest<{ changes: ConfigChange[] }>('/api/changes');
    setChanges(res.changes);
  };

  useEffect(() => {
    loadChanges().catch(() => {});
  }, []);

  const handleRunScan = async () => {
    const res = await apiRequest<{ results: Array<{ hostname: string; status: string; baselineHash: string; currentHash: string }> }>('/api/changes/scan', {
      method: 'POST',
    });
    setScanResults(res.results);
    await loadChanges();
    await onAction();
  };

  const handleSimulateDrift = async () => {
    await apiRequest('/api/changes/simulate-drift', {
      method: 'POST',
      body: JSON.stringify({ deviceId: selectedDeviceId, confirmed: true }),
    });
    setConfirmSimulate(false);
    await loadChanges();
    await onAction();
  };

  const handleResolve = async (id: number, resolution: 'approve' | 'revert') => {
    await apiRequest(`/api/changes/${id}/resolve`, {
      method: 'POST',
      body: JSON.stringify({ resolution }),
    });
    setInspectChange(null);
    await loadChanges();
    await onAction();
  };

  const canModify = userRole === 'admin' || userRole === 'operator';

  return (
    <div className="space-y-6">
      <div className="bg-white border border-slate-200 rounded-xl p-5 flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="font-display text-base font-semibold text-slate-900">SHA-256 Configuration Integrity &amp; Drift Monitor</h2>
          <p className="text-xs text-slate-500 mt-0.5">
            Compares live device configurations against golden SHA-256 baselines and detects unauthorized out-of-band edits.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-3">
          <button
            onClick={handleRunScan}
            className="px-4 py-2 bg-blue-700 hover:bg-blue-800 text-white text-xs font-medium rounded-lg whitespace-nowrap"
          >
            Run Integrity Check Now
          </button>
          {canModify && (
            <div className="flex items-center gap-2">
              <select
                value={selectedDeviceId}
                onChange={(e) => setSelectedDeviceId(Number(e.target.value))}
                className="px-2.5 py-2 text-xs border border-slate-300 rounded-lg bg-white"
              >
                {devices.map((d) => (
                  <option key={d.id} value={d.id}>
                    {d.hostname}
                  </option>
                ))}
              </select>
              <button
                onClick={() => setConfirmSimulate(true)}
                className="px-3 py-2 border border-red-300 text-red-700 hover:bg-red-50 text-xs font-medium rounded-lg whitespace-nowrap"
              >
                Simulate Unauthorized Drift
              </button>
            </div>
          )}
        </div>
      </div>

      {confirmSimulate && (
        <div className="p-4 bg-red-50 border border-red-200 rounded-xl flex flex-wrap items-center justify-between gap-3">
          <p className="text-xs text-red-800 font-medium">
            Confirm injecting simulated unauthorized CLI modifications (enabling Telnet + HTTP server) for drift detection testing?
          </p>
          <div className="flex gap-2">
            <button onClick={() => setConfirmSimulate(false)} className="px-3 py-1.5 text-xs bg-white border border-slate-300 rounded-lg">
              Cancel
            </button>
            <button onClick={handleSimulateDrift} className="px-4 py-1.5 text-xs font-medium bg-red-700 text-white rounded-lg">
              Inject Test Drift
            </button>
          </div>
        </div>
      )}

      {scanResults.length > 0 && (
        <div className="bg-white border border-slate-200 rounded-xl p-5">
          <h3 className="font-display text-sm font-semibold text-slate-900 mb-3">Latest SHA-256 Baseline Audit</h3>
          <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
            {scanResults.map((r) => (
              <div key={r.hostname} className="p-3 border border-slate-200 rounded-lg text-xs">
                <div className="flex items-center justify-between">
                  <span className="font-semibold text-slate-900">{r.hostname}</span>
                  <span className={r.status === 'COMPLIANT' ? 'text-emerald-700 font-semibold' : 'text-red-700 font-semibold'}>
                    {r.status === 'COMPLIANT' ? 'Match' : 'Drift Detected'}
                  </span>
                </div>
                <p className="mt-1 font-mono text-slate-500 truncate">Base: {r.baselineHash.slice(0, 16)}...</p>
                <p className="font-mono text-slate-500 truncate">Live: {r.currentHash.slice(0, 16)}...</p>
              </div>
            ))}
          </div>
        </div>
      )}

      {inspectChange && (
        <div className="bg-white border border-slate-200 rounded-xl p-5 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h3 className="font-display text-base font-semibold text-slate-900">
                Before &amp; After Configuration Comparison — {inspectChange.hostname}
              </h3>
              <p className="text-xs text-slate-500">{inspectChange.diff_summary}</p>
            </div>
            <div className="flex items-center gap-2">
              {canModify && !inspectChange.resolved && (
                <>
                  <button
                    onClick={() => handleResolve(inspectChange.id, 'revert')}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 bg-blue-700 text-white text-xs font-medium rounded-lg"
                  >
                    <RotateCcw className="w-3.5 h-3.5" />
                    Revert to Baseline
                  </button>
                  <button
                    onClick={() => handleResolve(inspectChange.id, 'approve')}
                    className="px-3 py-1.5 border border-slate-300 text-slate-700 text-xs font-medium rounded-lg"
                  >
                    Approve as Baseline
                  </button>
                </>
              )}
              <button onClick={() => setInspectChange(null)} className="px-3 py-1.5 text-xs text-slate-500">
                Close
              </button>
            </div>
          </div>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <div>
              <p className="text-xs font-medium text-slate-600 mb-1">Baseline Configuration ({inspectChange.previous_hash.slice(0, 12)}...)</p>
              <pre className="p-3 bg-slate-950 text-slate-200 text-xs font-mono rounded-lg overflow-x-auto max-h-64">{inspectChange.previous_config}</pre>
            </div>
            <div>
              <p className="text-xs font-medium text-slate-600 mb-1">Detected Configuration ({inspectChange.new_hash.slice(0, 12)}...)</p>
              <pre className="p-3 bg-slate-950 text-amber-200 text-xs font-mono rounded-lg overflow-x-auto max-h-64">{inspectChange.new_config}</pre>
            </div>
          </div>
        </div>
      )}

      <div className="bg-white border border-slate-200 rounded-xl p-5 overflow-x-auto">
        <h3 className="font-display text-base font-semibold text-slate-900 mb-4">Configuration Change Log</h3>
        <table className="w-full text-left border-collapse text-sm">
          <thead>
            <tr className="border-b border-slate-200 text-xs text-slate-500">
              <th className="py-2.5 pr-4">Device</th>
              <th className="py-2.5 pr-4">Classification</th>
              <th className="py-2.5 pr-4">Diff Summary</th>
              <th className="py-2.5 pr-4">Severity</th>
              <th className="py-2.5 pr-4">Status</th>
              <th className="py-2.5 pr-4">Detected At</th>
              <th className="py-2.5 text-right">Actions</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100">
            {changes.map((c) => (
              <tr key={c.id} className="hover:bg-slate-50">
                <td className="py-2.5 pr-4 font-medium text-slate-900">{c.hostname}</td>
                <td className="py-2.5 pr-4 text-xs">
                  <span className={c.is_authorized ? 'text-slate-600' : 'text-red-700 font-semibold'}>
                    {c.is_authorized ? 'Authorized Change' : 'Unauthorized Drift'}
                  </span>
                </td>
                <td className="py-2.5 pr-4 text-xs text-slate-600 font-mono">{c.diff_summary}</td>
                <td className="py-2.5 pr-4 text-xs font-semibold">
                  <span className={c.severity === 'Critical' ? 'text-red-700' : 'text-slate-700'}>{c.severity}</span>
                </td>
                <td className="py-2.5 pr-4 text-xs text-slate-600">{c.resolved ? `Resolved (${c.resolved_by || 'system'})` : 'Pending Review'}</td>
                <td className="py-2.5 pr-4 font-mono text-xs text-slate-500 tabular-nums">{c.detected_at}</td>
                <td className="py-2.5 text-right whitespace-nowrap">
                  <button onClick={() => setInspectChange(c)} className="text-xs font-medium text-blue-700 hover:text-blue-800">
                    Inspect Diff
                  </button>
                </td>
              </tr>
            ))}
            {changes.length === 0 && (
              <tr>
                <td colSpan={7} className="py-8 text-center text-sm text-slate-500">
                  No configuration changes recorded yet.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}

export function FirewallAuditingView({
  devices,
  userRole,
  onAudited,
}: {
  devices: Device[];
  userRole: UserRole;
  onAudited: () => Promise<void>;
}) {
  const fwDevices = devices.filter((d) => d.device_type === 'Firewall' || d.device_type === 'Router');
  const [selectedDeviceId, setSelectedDeviceId] = useState<number>(fwDevices[0]?.id || devices[0]?.id || 1);
  const [rules, setRules] = useState<FirewallRule[]>([]);
  const [findings, setFindings] = useState<FirewallFinding[]>([]);
  const [complianceScore, setComplianceScore] = useState(100);
  const [showAdd, setShowAdd] = useState(false);

  const [ruleName, setRuleName] = useState('');
  const [ruleOrder, setRuleOrder] = useState('70');
  const [action, setAction] = useState<'ALLOW' | 'DENY'>('ALLOW');
  const [direction, setDirection] = useState<'INBOUND' | 'OUTBOUND'>('INBOUND');
  const [protocol, setProtocol] = useState('TCP');
  const [sourceCidr, setSourceCidr] = useState('0.0.0.0/0');
  const [destinationCidr, setDestinationCidr] = useState('10.10.0.0/24');
  const [destinationPort, setDestinationPort] = useState('3389');

  const loadRules = async (devId: number) => {
    const res = await apiRequest<{ rules: FirewallRule[]; findings: FirewallFinding[]; complianceScore: number }>(
      `/api/firewall/rules?deviceId=${devId}`
    );
    setRules(res.rules);
    setFindings(res.findings);
    setComplianceScore(res.complianceScore);
  };

  useEffect(() => {
    if (selectedDeviceId) loadRules(selectedDeviceId).catch(() => {});
  }, [selectedDeviceId]);

  const handleRunAudit = async () => {
    const res = await apiRequest<{ findings: FirewallFinding[]; complianceScore: number }>('/api/firewall/audit', {
      method: 'POST',
      body: JSON.stringify({ deviceId: selectedDeviceId }),
    });
    setFindings(res.findings);
    setComplianceScore(res.complianceScore);
    await loadRules(selectedDeviceId);
    await onAudited();
  };

  const handleAddRule = async (e: FormEvent) => {
    e.preventDefault();
    await apiRequest('/api/firewall/rules', {
      method: 'POST',
      body: JSON.stringify({
        deviceId: selectedDeviceId,
        ruleOrder: Number(ruleOrder),
        ruleName,
        action,
        direction,
        protocol,
        sourceCidr,
        destinationCidr,
        destinationPort,
      }),
    });
    setShowAdd(false);
    setRuleName('');
    await loadRules(selectedDeviceId);
  };

  const handleDeleteRule = async (id: number) => {
    await apiRequest(`/api/firewall/rules/${id}`, { method: 'DELETE' });
    await loadRules(selectedDeviceId);
  };

  const canModify = userRole === 'admin' || userRole === 'operator';

  return (
    <div className="space-y-6">
      <div className="bg-white border border-slate-200 rounded-xl p-5 flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="font-display text-base font-semibold text-slate-900">Firewall Policy Security Auditing</h2>
          <p className="text-xs text-slate-500 mt-0.5">
            Audits ACLs for overly permissive rules, risky open ports, duplicate entries, insecure management access, and missing default-deny policies.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-3">
          <div className="text-right pr-3 border-r border-slate-200">
            <p className="text-xs text-slate-500">Compliance Score</p>
            <p className={`font-mono text-lg font-semibold tabular-nums ${complianceScore >= 80 ? 'text-emerald-700' : complianceScore >= 50 ? 'text-amber-700' : 'text-red-700'}`}>
              {complianceScore}/100
            </p>
          </div>
          <select
            value={selectedDeviceId}
            onChange={(e) => setSelectedDeviceId(Number(e.target.value))}
            className="px-3 py-2 text-xs border border-slate-300 rounded-lg bg-white"
          >
            {devices.map((d) => (
              <option key={d.id} value={d.id}>
                {d.hostname} ({d.device_type})
              </option>
            ))}
          </select>
          <button
            onClick={handleRunAudit}
            className="px-4 py-2 bg-blue-700 hover:bg-blue-800 text-white text-xs font-medium rounded-lg whitespace-nowrap"
          >
            Run Security Audit
          </button>
          {canModify && (
            <button
              onClick={() => setShowAdd(!showAdd)}
              className="inline-flex items-center gap-1.5 px-3 py-2 border border-slate-300 text-slate-700 hover:bg-slate-50 text-xs font-medium rounded-lg whitespace-nowrap"
            >
              <Plus className="w-3.5 h-3.5" />
              Add Test Rule
            </button>
          )}
        </div>
      </div>

      {showAdd && (
        <form onSubmit={handleAddRule} className="bg-white border border-slate-200 rounded-xl p-5 grid grid-cols-1 md:grid-cols-4 gap-3">
          <input required value={ruleName} onChange={(e) => setRuleName(e.target.value)} placeholder="Rule Name (e.g. ALLOW_RDP)" className="px-3 py-2 text-xs border border-slate-300 rounded-lg" />
          <input type="number" value={ruleOrder} onChange={(e) => setRuleOrder(e.target.value)} placeholder="Order" className="px-3 py-2 text-xs border border-slate-300 rounded-lg font-mono" />
          <select value={action} onChange={(e) => setAction(e.target.value as 'ALLOW' | 'DENY')} className="px-3 py-2 text-xs border border-slate-300 rounded-lg bg-white">
            <option value="ALLOW">ALLOW</option>
            <option value="DENY">DENY</option>
          </select>
          <select value={direction} onChange={(e) => setDirection(e.target.value as 'INBOUND' | 'OUTBOUND')} className="px-3 py-2 text-xs border border-slate-300 rounded-lg bg-white">
            <option value="INBOUND">INBOUND</option>
            <option value="OUTBOUND">OUTBOUND</option>
          </select>
          <input value={protocol} onChange={(e) => setProtocol(e.target.value)} placeholder="Protocol (TCP/UDP/ANY)" className="px-3 py-2 text-xs border border-slate-300 rounded-lg font-mono" />
          <input value={sourceCidr} onChange={(e) => setSourceCidr(e.target.value)} placeholder="Source CIDR" className="px-3 py-2 text-xs border border-slate-300 rounded-lg font-mono" />
          <input value={destinationCidr} onChange={(e) => setDestinationCidr(e.target.value)} placeholder="Dest CIDR" className="px-3 py-2 text-xs border border-slate-300 rounded-lg font-mono" />
          <div className="flex gap-2">
            <input value={destinationPort} onChange={(e) => setDestinationPort(e.target.value)} placeholder="Port (e.g. 443, any)" className="flex-1 px-3 py-2 text-xs border border-slate-300 rounded-lg font-mono" />
            <button type="submit" className="px-4 py-2 bg-blue-700 text-white text-xs font-medium rounded-lg">
              Save
            </button>
          </div>
        </form>
      )}

      {/* Audit Findings Panel */}
      <div className="bg-white border border-slate-200 rounded-xl p-5">
        <div className="flex items-center gap-2 mb-4">
          <ShieldAlert className="w-4 h-4 text-red-700" />
          <h3 className="font-display text-base font-semibold text-slate-900">Audit Findings ({findings.length})</h3>
        </div>
        {findings.length === 0 ? (
          <p className="text-sm text-emerald-700 font-medium">All evaluated firewall policies conform to baseline security standards.</p>
        ) : (
          <div className="divide-y divide-slate-100">
            {findings.map((f, idx) => (
              <div key={idx} className="py-3 flex flex-col md:flex-row md:items-start justify-between gap-2">
                <div>
                  <p className="text-sm font-medium text-slate-900">
                    <span className={f.severity === 'Critical' ? 'text-red-700 font-semibold' : f.severity === 'High' ? 'text-orange-700 font-semibold' : 'text-amber-700 font-semibold'}>
                      [{f.severity}]
                    </span>{' '}
                    {f.category} — <span className="font-mono text-xs">{f.ruleName}</span>
                  </p>
                  <p className="text-xs text-slate-600 mt-1">{f.issue}</p>
                  <p className="text-xs text-blue-700 mt-0.5">Recommendation: {f.recommendation}</p>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Rules Table */}
      <div className="bg-white border border-slate-200 rounded-xl p-5 overflow-x-auto">
        <h3 className="font-display text-base font-semibold text-slate-900 mb-4">Evaluated Firewall Rule Chain (Read-Only Safe Audit)</h3>
        <table className="w-full text-left border-collapse text-sm">
          <thead>
            <tr className="border-b border-slate-200 text-xs text-slate-500">
              <th className="py-2.5 pr-4">#</th>
              <th className="py-2.5 pr-4">Rule Name</th>
              <th className="py-2.5 pr-4">Action</th>
              <th className="py-2.5 pr-4">Direction</th>
              <th className="py-2.5 pr-4">Source</th>
              <th className="py-2.5 pr-4">Destination</th>
              <th className="py-2.5 pr-4">Port/Proto</th>
              <th className="py-2.5 pr-4">Audit Result</th>
              <th className="py-2.5 text-right">Actions</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100">
            {rules.map((r) => (
              <tr key={r.id} className="hover:bg-slate-50">
                <td className="py-2.5 pr-4 font-mono text-xs text-slate-500 tabular-nums">{r.rule_order}</td>
                <td className="py-2.5 pr-4 font-medium text-slate-900 font-mono text-xs">{r.rule_name}</td>
                <td className="py-2.5 pr-4 text-xs font-semibold">{r.action}</td>
                <td className="py-2.5 pr-4 text-xs text-slate-600">{r.direction}</td>
                <td className="py-2.5 pr-4 font-mono text-xs text-slate-700">{r.source_cidr}</td>
                <td className="py-2.5 pr-4 font-mono text-xs text-slate-700">{r.destination_cidr}</td>
                <td className="py-2.5 pr-4 font-mono text-xs text-slate-700">
                  {r.destination_port}/{r.protocol}
                </td>
                <td className="py-2.5 pr-4 text-xs font-semibold">
                  <span className={r.audit_status === 'Pass' ? 'text-emerald-700' : r.audit_status === 'Warning' ? 'text-amber-700' : 'text-red-700'}>
                    {r.audit_status}
                  </span>
                </td>
                <td className="py-2.5 text-right">
                  {canModify && (
                    <button onClick={() => handleDeleteRule(r.id)} className="text-red-600 hover:text-red-800" title="Remove rule">
                      <Trash2 className="w-3.5 h-3.5 inline" />
                    </button>
                  )}
                </td>
              </tr>
            ))}
            {rules.length === 0 && (
              <tr>
                <td colSpan={9} className="py-8 text-center text-sm text-slate-500">
                  No firewall rules loaded for this device.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}
