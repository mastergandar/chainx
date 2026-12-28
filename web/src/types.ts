export type UDPQuality = 'native' | 'xudp' | 'tcp';

export interface Inbound {
  id: string;
  name: string;
  short: string;
  protocol: string;
  tag: string;
  port: number;
  listen: string;
  network: string;
  security: string;
  flow?: string;
  path?: string;
  serviceName?: string;
  portHopping?: string;
  sni: string;
  udpQuality: UDPQuality;
  enabled: boolean;
  note: string;
}

export interface ExitNode {
  id: string;
  name: string;
  protocol: string;
  tag: string;
  address: string;
  port: number;
  region: string;
  pingMs: number;
  udpQuality: UDPQuality;
  builtin?: boolean;
  rawUri?: string;
}

export interface UDPAssessment {
  level: 'ok' | 'warn' | 'err';
  label: string;
  short: string;
  description: string;
  estimatedPingMs: number;
}

export interface ChainView {
  id: string;
  name: string;
  mode: 'server' | 'e2e';
  inboundId: string;
  exitIds: string[];
  enabled: boolean;
  createdAt: string;
  assessment: UDPAssessment;
  activeUsers: number;
}

export interface User {
  id: string;
  name: string;
  coreHint: 'mihomo' | 'xray' | 'android';
  token: string;
  uuid: string;
  hy2Auth: string;
  chainIds: string[];
  enabled: boolean;
  uplinkBytes: number;
  downlinkBytes: number;
}

export interface ServerSettings {
  serverHost: string;
  argoDomain: string;
  preferredCdn: string;
  panelPort: number;
  xrayApiPort: number;
  adminPath: string;
  sni: string;
  realityPublicKey: string;
  realityShortId: string;
  tlsCertSha256: string;
  fingerprint: string;
  includeLocalInbounds: boolean;
  xrayLogLevel?: string;
  dataDir: string;
  xrayBin: string;
}

export interface CertInfo {
  exists: boolean;
  selfSigned: boolean;
  subject: string;
  issuer: string;
  dnsNames?: string[];
  notBefore?: string;
  notAfter?: string;
  daysLeft: number;
  sha256: string;
}

export interface CertStatus {
  cert: CertInfo;
  port80Free: boolean;
  port80Note?: string;
  jobState: 'idle' | 'running' | 'succeeded' | 'failed';
  jobDomain?: string;
  startedAt?: string;
  finishedAt?: string;
  lastError?: string;
  logs: string[];
}

export interface LogsResponse {
  source: string;
  content: string;
  logLevel: string;
}

export interface SysctlItem {
  key: string;
  label: string;
  current: string;
  recommended: string;
  ok: boolean;
}

export interface NetAudit {
  loadAvg: string;
  memSummary: string;
  allOk: boolean;
  items: SysctlItem[];
}

export interface ExitBenchResult {
  exitId: string;
  name: string;
  protocol: string;
  address: string;
  samples: number;
  minMs: number;
  avgMs: number;
  maxMs: number;
  jitterMs: number;
  lossPct: number;
  verdict: 'excellent' | 'good' | 'unstable' | 'down';
}

export interface XrayStatus {
  running: boolean;
  dryRun: boolean;
  configPath: string;
  apiServer: string;
  lastReload: string;
  lastError?: string;
  reloadCount: number;
}

export interface ArgoXAuditItem {
  resource: string;
  argox: string;
  chainx: string;
  status: string;
  detail: string;
}

export interface DNSServer {
  id: string;
  name: string;
  protocol: 'doh' | 'dot' | 'doq' | 'udp' | 'tcp';
  address: string;
  role: 'primary' | 'fallback' | 'bootstrap';
  domains?: string[];
  enabled: boolean;
  builtin?: boolean;
}

export interface DNSConfig {
  enabled: boolean;
  queryStrategy: 'UseIPv4' | 'UseIP' | 'UseIPv6';
  mihomoMode: 'fake-ip' | 'redir-host';
  disableCache: boolean;
  disableFallback: boolean;
  testDomain: string;
  servers: DNSServer[];
}

export interface DNSProbeResult {
  serverId: string;
  name: string;
  protocol: string;
  address: string;
  domain: string;
  ok: boolean;
  latencyMs: number;
  answers?: string[];
  tlsInfo?: string;
  poisoned: boolean;
  note?: string;
  error?: string;
}

export interface APIState {
  settings: ServerSettings;
  dns: DNSConfig;
  inbounds: Inbound[];
  exits: ExitNode[];
  chains: ChainView[];
  users: User[];
  xrayStatus: XrayStatus;
  argoxAudit: ArgoXAuditItem[];
}
