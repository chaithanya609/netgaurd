let memoryToken: string | null = null;
let memoryCsrf: string | null = null;

export function setSessionCredentials(token: string | null, csrfToken: string | null): void {
  memoryToken = token;
  memoryCsrf = csrfToken;
}

export function getSessionToken(): string | null {
  return memoryToken;
}

export async function apiRequest<T>(path: string, options: RequestInit = {}): Promise<T> {
  const headers = new Headers(options.headers || {});
  if (!headers.has('Content-Type') && options.body) {
    headers.set('Content-Type', 'application/json');
  }
  if (memoryToken) {
    headers.set('Authorization', `Bearer ${memoryToken}`);
  }
  if (memoryCsrf && options.method && !['GET', 'HEAD', 'OPTIONS'].includes(options.method.toUpperCase())) {
    headers.set('X-CSRF-Token', memoryCsrf);
  }

  const res = await fetch(path, {
    ...options,
    headers,
  });

  const contentType = res.headers.get('content-type') || '';
  if (!res.ok) {
    if (contentType.includes('application/json')) {
      const errData = (await res.json()) as { error?: string };
      throw new Error(errData.error || `Request failed (${res.status})`);
    }
    throw new Error(`Request failed (${res.status})`);
  }

  return (await res.json()) as T;
}

export async function downloadReportFile(format: 'csv' | 'pdf', section: string): Promise<void> {
  const headers = new Headers();
  if (memoryToken) {
    headers.set('Authorization', `Bearer ${memoryToken}`);
  }
  const res = await fetch(`/api/reports/export?format=${encodeURIComponent(format)}&section=${encodeURIComponent(section)}`, {
    method: 'GET',
    headers,
  });
  if (!res.ok) {
    throw new Error(`Failed to export ${format.toUpperCase()} report`);
  }
  const blob = await res.blob();
  const disposition = res.headers.get('content-disposition') || '';
  const match = /filename="([^"]+)"/.exec(disposition);
  const filename = match ? match[1] : `netguard_${section}_report.${format}`;

  const url = URL.createObjectURL(blob);
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = filename;
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  URL.revokeObjectURL(url);
}
