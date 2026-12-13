import { useEffect, useState, type FormEvent } from 'react';
import { ShieldCheck, Lock, UserPlus, LogIn, Server } from 'lucide-react';
import { apiRequest, setSessionCredentials } from '../api';
import type { AuthUser } from '../types';

interface AuthViewsProps {
  initialized: boolean;
  requiresSetupPasscode: boolean;
  onAuthenticated: (user: AuthUser) => void;
}

export function AuthViews({ initialized, requiresSetupPasscode, onAuthenticated }: AuthViewsProps) {
  const [mode, setMode] = useState<'bootstrap' | 'login' | 'register'>(initialized ? 'login' : 'bootstrap');

  useEffect(() => {
    setMode(initialized ? 'login' : 'bootstrap');
  }, [initialized]);
  const [identifier, setIdentifier] = useState('');
  const [username, setUsername] = useState('');
  const [email, setEmail] = useState('');
  const [fullName, setFullName] = useState('');
  const [password, setPassword] = useState('');
  const [requestedRole, setRequestedRole] = useState<'operator' | 'auditor'>('operator');
  const [setupPasscode, setSetupPasscode] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleBootstrap = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setLoading(true);
    try {
      const data = await apiRequest<{ token: string; csrfToken: string; user: AuthUser }>('/api/auth/bootstrap-admin', {
        method: 'POST',
        body: JSON.stringify({ username, email, fullName, password, setupPasscode }),
      });
      setSessionCredentials(data.token, data.csrfToken);
      onAuthenticated(data.user);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Initialization failed.');
    } finally {
      setLoading(false);
    }
  };

  const handleLogin = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setLoading(true);
    try {
      const data = await apiRequest<{ token: string; csrfToken: string; user: AuthUser }>('/api/auth/login', {
        method: 'POST',
        body: JSON.stringify({ identifier, password }),
      });
      setSessionCredentials(data.token, data.csrfToken);
      onAuthenticated(data.user);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Authentication failed.');
    } finally {
      setLoading(false);
    }
  };

  const handleRegister = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setLoading(true);
    try {
      const data = await apiRequest<{ token: string; csrfToken: string; user: AuthUser }>('/api/auth/register', {
        method: 'POST',
        body: JSON.stringify({ username, email, fullName, password, requestedRole }),
      });
      setSessionCredentials(data.token, data.csrfToken);
      onAuthenticated(data.user);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Registration failed.');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="min-h-screen bg-slate-50 flex flex-col lg:flex-row">
      {/* Left Structural Navy Briefing Panel */}
      <div className="lg:w-[44%] bg-slate-900 text-white p-10 lg:p-14 flex flex-col justify-between">
        <div>
          <div className="flex items-center gap-3 text-blue-400">
            <ShieldCheck className="w-6 h-6" />
            <span className="font-display text-lg font-semibold tracking-tight text-white">NetGuard Enterprise</span>
          </div>
          <h1 className="mt-10 font-display text-3xl lg:text-4xl font-semibold leading-tight tracking-tight text-balance">
            Automated Network Configuration and Security Management
          </h1>
          <p className="mt-4 text-slate-300 text-base leading-relaxed max-w-md">
            Centralized device discovery, template-driven SSH/Ansible automation, SHA-256 integrity drift detection, firewall rule auditing, and real-time traffic inspection.
          </p>
        </div>

        <div className="mt-12 space-y-5 border-t border-slate-800 pt-8">
          <div className="flex items-start gap-3">
            <Server className="w-5 h-5 text-blue-400 shrink-0 mt-0.5" />
            <div>
              <p className="text-sm font-medium text-white">Simulated Enterprise Campus Ready</p>
              <p className="text-xs text-slate-400 mt-0.5">
                Pre-seeded SQLite topology with routers, core switches, perimeter firewall, and servers for immediate verification.
              </p>
            </div>
          </div>
          <div className="flex items-start gap-3">
            <Lock className="w-5 h-5 text-blue-400 shrink-0 mt-0.5" />
            <div>
              <p className="text-sm font-medium text-white">Role-Based Access &amp; Cryptographic Integrity</p>
              <p className="text-xs text-slate-400 mt-0.5">
                Scrypt password hashing, HMAC session tokens, CSRF verification, AES-256-GCM credential vault, and SHA-256 baselines.
              </p>
            </div>
          </div>
        </div>
      </div>

      {/* Right Authentication Form Surface */}
      <div className="flex-1 flex items-center justify-center p-6 lg:p-12">
        <div className="w-full max-w-md bg-white border border-slate-200 rounded-xl p-8">
          {!initialized && mode === 'bootstrap' ? (
            <>
              <div className="mb-6">
                <p className="text-xs font-medium text-blue-700">Initial System Setup</p>
                <h2 className="mt-1 font-display text-2xl font-semibold text-slate-900">Claim Administrator Account</h2>
                <p className="mt-1.5 text-sm text-slate-600">
                  Create the primary administrator account to unlock the network automation console.
                </p>
              </div>
              {error && (
                <div className="mb-4 p-3 rounded-lg bg-red-50 border border-red-200 text-xs text-red-700 font-medium">
                  {error}
                </div>
              )}
              <form onSubmit={handleBootstrap} className="space-y-4">
                <div>
                  <label className="block text-xs font-medium text-slate-700 mb-1">Full Name</label>
                  <input
                    type="text"
                    required
                    value={fullName}
                    onChange={(e) => setFullName(e.target.value)}
                    placeholder="Alex Morgan"
                    className="w-full px-3 py-2 text-sm border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-blue-600"
                  />
                </div>
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                  <div>
                    <label className="block text-xs font-medium text-slate-700 mb-1">Username (no spaces)</label>
                    <input
                      type="text"
                      required
                      pattern="[a-zA-Z0-9_.-]{3,32}"
                      title="3-32 characters: letters, numbers, underscores, dots, or hyphens"
                      value={username}
                      onChange={(e) => setUsername(e.target.value)}
                      placeholder="netadmin"
                      className="w-full px-3 py-2 text-sm border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-blue-600"
                    />
                  </div>
                  <div>
                    <label className="block text-xs font-medium text-slate-700 mb-1">Email</label>
                    <input
                      type="email"
                      required
                      value={email}
                      onChange={(e) => setEmail(e.target.value)}
                      placeholder="admin@corp.local"
                      className="w-full px-3 py-2 text-sm border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-blue-600"
                    />
                  </div>
                </div>
                <div>
                  <label className="block text-xs font-medium text-slate-700 mb-1">Password (min 8 characters)</label>
                  <input
                    type="password"
                    required
                    minLength={8}
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    placeholder="••••••••••••"
                    className="w-full px-3 py-2 text-sm border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-blue-600"
                  />
                </div>
                {requiresSetupPasscode && (
                  <div>
                    <label className="block text-xs font-medium text-slate-700 mb-1">Admin Setup Passcode</label>
                    <input
                      type="password"
                      required
                      value={setupPasscode}
                      onChange={(e) => setSetupPasscode(e.target.value)}
                      placeholder="Environment setup passcode"
                      className="w-full px-3 py-2 text-sm border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-blue-600"
                    />
                  </div>
                )}
                <button
                  type="submit"
                  disabled={loading}
                  className="w-full py-2.5 px-4 bg-blue-700 hover:bg-blue-800 text-white text-sm font-medium rounded-lg transition-colors whitespace-nowrap disabled:opacity-60"
                >
                  {loading ? 'Initializing Console...' : 'Create Administrator & Launch'}
                </button>
              </form>
            </>
          ) : (
            <>
              <div className="flex items-center gap-1 p-1 bg-slate-100 rounded-lg mb-6">
                <button
                  type="button"
                  onClick={() => {
                    setMode('login');
                    setError(null);
                  }}
                  className={`flex-1 flex items-center justify-center gap-2 py-2 text-xs font-medium rounded-md transition-colors whitespace-nowrap ${
                    mode === 'login' ? 'bg-white text-slate-900 shadow-sm' : 'text-slate-600 hover:text-slate-900'
                  }`}
                >
                  <LogIn className="w-3.5 h-3.5" />
                  Sign In
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setMode('register');
                    setError(null);
                  }}
                  className={`flex-1 flex items-center justify-center gap-2 py-2 text-xs font-medium rounded-md transition-colors whitespace-nowrap ${
                    mode === 'register' ? 'bg-white text-slate-900 shadow-sm' : 'text-slate-600 hover:text-slate-900'
                  }`}
                >
                  <UserPlus className="w-3.5 h-3.5" />
                  Register Account
                </button>
              </div>

              {error && (
                <div className="mb-4 p-3 rounded-lg bg-red-50 border border-red-200 text-xs text-red-700 font-medium">
                  {error}
                </div>
              )}

              {mode === 'login' ? (
                <form onSubmit={handleLogin} className="space-y-4">
                  <div>
                    <h2 className="font-display text-xl font-semibold text-slate-900">Sign in to NetGuard</h2>
                    <p className="mt-1 text-xs text-slate-500">Enter your operator, auditor, or administrator credentials.</p>
                  </div>
                  <div>
                    <label className="block text-xs font-medium text-slate-700 mb-1">Username or Email</label>
                    <input
                      type="text"
                      required
                      value={identifier}
                      onChange={(e) => setIdentifier(e.target.value)}
                      placeholder="netadmin"
                      className="w-full px-3 py-2 text-sm border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-blue-600"
                    />
                  </div>
                  <div>
                    <label className="block text-xs font-medium text-slate-700 mb-1">Password</label>
                    <input
                      type="password"
                      required
                      value={password}
                      onChange={(e) => setPassword(e.target.value)}
                      placeholder="••••••••••••"
                      className="w-full px-3 py-2 text-sm border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-blue-600"
                    />
                  </div>
                  <button
                    type="submit"
                    disabled={loading}
                    className="w-full py-2.5 px-4 bg-blue-700 hover:bg-blue-800 text-white text-sm font-medium rounded-lg transition-colors whitespace-nowrap disabled:opacity-60"
                  >
                    {loading ? 'Verifying Credentials...' : 'Sign In'}
                  </button>
                </form>
              ) : (
                <form onSubmit={handleRegister} className="space-y-4">
                  <div>
                    <h2 className="font-display text-xl font-semibold text-slate-900">Create Operator / Auditor Account</h2>
                    <p className="mt-1 text-xs text-slate-500">Administrators can adjust role assignments in System Settings.</p>
                  </div>
                  <div>
                    <label className="block text-xs font-medium text-slate-700 mb-1">Full Name</label>
                    <input
                      type="text"
                      required
                      value={fullName}
                      onChange={(e) => setFullName(e.target.value)}
                      placeholder="Priya Sharma"
                      className="w-full px-3 py-2 text-sm border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-blue-600"
                    />
                  </div>
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                    <div>
                      <label className="block text-xs font-medium text-slate-700 mb-1">Username</label>
                      <input
                        type="text"
                        required
                        value={username}
                        onChange={(e) => setUsername(e.target.value)}
                        placeholder="psharma"
                        className="w-full px-3 py-2 text-sm border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-blue-600"
                      />
                    </div>
                    <div>
                      <label className="block text-xs font-medium text-slate-700 mb-1">Email</label>
                      <input
                        type="email"
                        required
                        value={email}
                        onChange={(e) => setEmail(e.target.value)}
                        placeholder="priya@corp.local"
                        className="w-full px-3 py-2 text-sm border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-blue-600"
                      />
                    </div>
                  </div>
                  <div>
                    <label className="block text-xs font-medium text-slate-700 mb-1">Role Assignment</label>
                    <select
                      value={requestedRole}
                      onChange={(e) => setRequestedRole(e.target.value as 'operator' | 'auditor')}
                      className="w-full px-3 py-2 text-sm border border-slate-300 rounded-lg bg-white focus:outline-none focus:ring-2 focus:ring-blue-600"
                    >
                      <option value="operator">Network Operator (Deploy, Backup, Alerts)</option>
                      <option value="auditor">Security Auditor (Read, Firewall Audit, Reports)</option>
                    </select>
                  </div>
                  <div>
                    <label className="block text-xs font-medium text-slate-700 mb-1">Password (min 8 characters)</label>
                    <input
                      type="password"
                      required
                      minLength={8}
                      value={password}
                      onChange={(e) => setPassword(e.target.value)}
                      placeholder="••••••••••••"
                      className="w-full px-3 py-2 text-sm border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-blue-600"
                    />
                  </div>
                  <button
                    type="submit"
                    disabled={loading}
                    className="w-full py-2.5 px-4 bg-blue-700 hover:bg-blue-800 text-white text-sm font-medium rounded-lg transition-colors whitespace-nowrap disabled:opacity-60"
                  >
                    {loading ? 'Creating Account...' : 'Create Account'}
                  </button>
                </form>
              )}
            </>
          )}
        </div>
      </div>
    </div>
  );
}
