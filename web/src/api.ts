import type { APIState, CertStatus, DNSConfig, DNSProbeResult, DNSServer, ExitBenchResult, LogsResponse, NetAudit } from './types';

const TOKEN_KEY = 'chainx_token';

export function getToken(): string {
  return localStorage.getItem(TOKEN_KEY) || '';
}

export function setToken(t: string): void {
  if (t) {
    localStorage.setItem(TOKEN_KEY, t);
  } else {
    localStorage.removeItem(TOKEN_KEY);
  }
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const token = getToken();
  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
    ...((init?.headers as Record<string, string>) || {}),
  };
  if (token) headers['Authorization'] = `Bearer ${token}`;

  const res = await fetch(path, { ...init, headers });
  if (res.status === 401) {
    setToken('');
    throw new Error('UNAUTHORIZED');
  }
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(data.error || `HTTP ${res.status}`);
  }
  return data as T;
}

export const api = {
  login: (password: string) =>
    request<{ token: string }>('/api/auth/login', {
      method: 'POST',
      body: JSON.stringify({ password }),
    }),
  logout: () => request('/api/auth/logout', { method: 'POST' }),
  state: () => request<APIState>('/api/state'),
  updateInbound: (id: string, body: Partial<{ enabled: boolean; port: number; sni: string; portHopping: string }>) =>
    request<APIState>(`/api/inbounds/${id}`, { method: 'PATCH', body: JSON.stringify(body) }),
  importExit: (uri: string, name?: string) =>
    request<{ exit: unknown; state: APIState }>('/api/exits/import', {
      method: 'POST',
      body: JSON.stringify({ uri, name }),
    }),
  deleteExit: (id: string) =>
    request<APIState>(`/api/exits/${id}`, { method: 'DELETE' }),
  pingExits: () =>
    request<APIState>('/api/exits/ping', { method: 'POST' }),
  createChain: (body: { name: string; mode: 'server' | 'e2e'; inboundId: string; exitIds: string[] }) =>
    request<{ chain: unknown; state: APIState }>('/api/chains', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  swapChainExit: (chainId: string, exitId: string, hop = 0) =>
    request<APIState>(`/api/chains/${chainId}/exit`, {
      method: 'PATCH',
      body: JSON.stringify({ exitId, hop }),
    }),
  deleteChain: (id: string) =>
    request<APIState>(`/api/chains/${id}`, { method: 'DELETE' }),
  createUser: (body: { name: string; coreHint: string; chainIds: string[] }) =>
    request<{ user: unknown; state: APIState }>('/api/users', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  updateUser: (id: string, body: Partial<{ name: string; coreHint: string; enabled: boolean; chainIds: string[] }>) =>
    request<APIState>(`/api/users/${id}`, { method: 'PATCH', body: JSON.stringify(body) }),
  deleteUser: (id: string) =>
    request<APIState>(`/api/users/${id}`, { method: 'DELETE' }),
  updateSettings: (body: Partial<{ serverHost: string; argoDomain: string; preferredCdn: string; sni: string; fingerprint: string; includeLocalInbounds: boolean; xrayLogLevel: string }>) =>
    request<APIState>('/api/settings', { method: 'PATCH', body: JSON.stringify(body) }),
  certStatus: () => request<CertStatus>('/api/cert/status'),
  issueCert: (body: { domain: string; email?: string; applyAsHost: boolean }) =>
    request<CertStatus>('/api/cert/issue', { method: 'POST', body: JSON.stringify(body) }),
  resetSelfSignedCert: () =>
    request<CertStatus>('/api/cert/self-signed', { method: 'POST' }),
  getLogs: (source: string, lines = 150) =>
    request<LogsResponse>(`/api/logs?source=${encodeURIComponent(source)}&lines=${lines}`),
  clearLogs: () =>
    request<{ ok: boolean }>('/api/logs/clear', { method: 'POST' }),
  netAudit: () => request<NetAudit>('/api/net/audit'),
  netOptimize: () => request<NetAudit>('/api/net/optimize', { method: 'POST' }),
  netBench: () =>
    request<{ results: ExitBenchResult[]; state: APIState }>('/api/net/bench', { method: 'POST' }),
  reloadXray: () =>
    request<APIState>('/api/xray/reload', { method: 'POST' }),
  updateDNS: (body: Partial<Omit<DNSConfig, 'servers'>>) =>
    request<APIState>('/api/dns', { method: 'PATCH', body: JSON.stringify(body) }),
  addDNSServer: (body: { name: string; protocol: string; address: string; role: string; domains: string[] }) =>
    request<{ server: DNSServer; state: APIState }>('/api/dns/servers', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  updateDNSServer: (id: string, body: Partial<{ name: string; address: string; role: string; domains: string[]; enabled: boolean }>) =>
    request<APIState>(`/api/dns/servers/${id}`, { method: 'PATCH', body: JSON.stringify(body) }),
  deleteDNSServer: (id: string) =>
    request<APIState>(`/api/dns/servers/${id}`, { method: 'DELETE' }),
  probeDNS: (body: { domain?: string; address?: string; protocol?: string; name?: string }) =>
    request<{ domain: string; results: DNSProbeResult[]; fastestId: string }>('/api/dns/probe', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  fetchSub: async (path: string) => {
    const res = await fetch(path);
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    return res.text();
  },
};
