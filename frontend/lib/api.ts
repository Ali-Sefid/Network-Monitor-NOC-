export const API_URL = process.env.NEXT_PUBLIC_API_URL ?? "http://localhost:8000";

export type TargetType = "ping" | "http" | "host" | "snmp" | "service";

export interface SnmpInterface {
  index: number;
  name: string;
  oper_status: "up" | "down";
  in_octets: number | null;
  out_octets: number | null;
}

export interface SnmpExtra {
  sys_name?: string | null;
  sys_descr?: string | null;
  uptime_seconds?: number | null;
  interfaces?: SnmpInterface[];
  /** Present instead of metrics when the poll failed — the reason is never silent. */
  error?: string;
  error_kind?: string;
  hint?: string;
  /** A custom monitoring OID was enabled but unreadable — the poll still succeeded. */
  custom_oid_error?: string | null;
}

export type SnmpProtocol = "v1" | "v2c" | "v3";
export type SnmpAuthProtocol = "none" | "md5" | "sha" | "sha224" | "sha256" | "sha384" | "sha512";
export type SnmpPrivProtocol = "none" | "des" | "aes128" | "aes192" | "aes256";

export const SNMP_PROTOCOLS: SnmpProtocol[] = ["v1", "v2c", "v3"];
export const SNMP_AUTH_PROTOCOLS: SnmpAuthProtocol[] = ["none", "md5", "sha", "sha224", "sha256", "sha384", "sha512"];
export const SNMP_PRIV_PROTOCOLS: SnmpPrivProtocol[] = ["none", "des", "aes128", "aes192", "aes256"];

export interface ServiceExtra {
  port: number;
}

export interface Sample {
  ts: number;
  up: number;
  latency_ms: number | null;
  status_code: number | null;
  cpu: number | null;
  mem: number | null;
  extra?: SnmpExtra | ServiceExtra | null;
}

export interface SnmpConfig {
  transport?: "mock" | "pysnmp";
  protocol?: SnmpProtocol;
  community?: string;
  port?: number;
  v3_user?: string;
  v3_auth_protocol?: SnmpAuthProtocol;
  v3_auth_key?: string;
  v3_priv_protocol?: SnmpPrivProtocol;
  v3_priv_key?: string;
  /** Off (the default) means polling uses the standard HOST-RESOURCES MIB OIDs. */
  custom_oids?: boolean;
  cpu_oid?: string;
  mem_oid?: string;
}

export interface Target extends SnmpConfig {
  name: string;
  type: TargetType;
  address: string;
  community_set?: boolean;
  v3_auth_key_set?: boolean;
  v3_priv_key_set?: boolean;
  latest: Sample | null;
}

export interface TargetInput extends SnmpConfig {
  name: string;
  type: TargetType;
  address: string;
}

export interface RuntimeSettings {
  interval_seconds: number;
  latency_threshold_ms: number;
  down_after_samples: number;
  sla_target_pct: number;
}

export interface Alert {
  id: number;
  target: string;
  ts: number;
  kind: string;
  message: string;
  active: number;
}

async function get<T>(path: string): Promise<T> {
  const res = await fetch(`${API_URL}${path}`, { cache: "no-store" });
  if (!res.ok) throw new Error(`API ${path} -> ${res.status}`);
  return res.json() as Promise<T>;
}

async function send<T>(method: string, path: string, body?: unknown): Promise<T> {
  const res = await fetch(`${API_URL}${path}`, {
    method,
    headers: body !== undefined ? { "Content-Type": "application/json" } : undefined,
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
  if (!res.ok) {
    let detail = `API ${path} -> ${res.status}`;
    try {
      const data = await res.json();
      if (data?.detail) detail = typeof data.detail === "string" ? data.detail : JSON.stringify(data.detail);
    } catch { /* keep default */ }
    throw new Error(detail);
  }
  if (res.status === 204) return undefined as T;
  return res.json() as Promise<T>;
}

export const fetchTargets = () => get<Target[]>("/api/targets");
export const fetchAlerts = () => get<{ active: Alert[]; recent: Alert[] }>("/api/alerts");
export const fetchHistory = (name: string, minutes = 60) =>
  get<{ target: string; minutes: number; samples: Sample[] }>(
    `/api/targets/${encodeURIComponent(name)}/history?minutes=${minutes}`,
  );

// --- Bandwidth (SNMP interface throughput, derived from counter deltas) ---

export interface BandwidthPoint {
  ts: number;
  in_bps: number | null;
  out_bps: number | null;
}

export interface InterfaceBandwidth {
  index: number;
  name: string;
  oper_status: "up" | "down" | "unknown";
  points: BandwidthPoint[];
}

export interface BandwidthResponse {
  target: string;
  minutes: number;
  interfaces: InterfaceBandwidth[];
}

export const fetchBandwidth = (name: string, minutes = 60) =>
  get<BandwidthResponse>(`/api/targets/${encodeURIComponent(name)}/bandwidth?minutes=${minutes}`);

// --- SNMP OID explorer (read-only GET / GETNEXT on a stored target) ---

export interface SnmpRow {
  oid: string;
  type: string;
  value: string;
}

export interface SnmpQueryResult {
  ok: boolean;
  target: string;
  address: string;
  oid: string;
  mode: "get" | "walk";
  rows: SnmpRow[];
  truncated: boolean;
  protocol?: SnmpProtocol;
  port?: number;
  elapsed_ms?: number;
  error?: string;
  error_kind?: string;
  hint?: string;
}

export const snmpQuery = (name: string, oid: string, mode: "get" | "walk", maxRows?: number) =>
  send<SnmpQueryResult>("POST", `/api/targets/${encodeURIComponent(name)}/snmp/query`,
    { oid, mode, max_rows: maxRows });

export const createTarget = (t: TargetInput) => send<Target>("POST", "/api/targets", t);
export const updateTarget = (name: string, t: TargetInput) =>
  send<Target>("PUT", `/api/targets/${encodeURIComponent(name)}`, t);
export const deleteTarget = (name: string) => send<void>("DELETE", `/api/targets/${encodeURIComponent(name)}`);
/** Undo a delete server-side, so write-only SNMP credentials come back too. */
export const restoreTarget = (name: string) =>
  send<Target>("POST", `/api/targets/${encodeURIComponent(name)}/restore`);

export const fetchSettings = () => get<RuntimeSettings>("/api/settings");
export const updateSettings = (s: Partial<RuntimeSettings>) => send<RuntimeSettings>("PUT", "/api/settings", s);

export interface UptimeHour {
  t: number;
  pct: number | null;
  samples: number;
}

export interface TargetUptime {
  name: string;
  type: TargetType;
  samples: number;
  uptime_pct: number | null;
  downtime_seconds: number;
  outages: number;
  longest_outage_seconds: number;
  sla_met: boolean;
  hours: UptimeHour[];
}

export interface UptimeReport {
  hours: number;
  sla_target_pct: number;
  generated_at: number;
  targets: TargetUptime[];
  fleet: {
    uptime_pct: number | null;
    downtime_seconds: number;
    samples: number;
    meeting_sla: number;
    total: number;
  };
}

export const fetchUptime = (hours = 24) => get<UptimeReport>(`/api/uptime?hours=${hours}`);

export type ChannelId = "telegram" | "slack" | "ntfy" | "email" | "webhook";

export interface TelegramConfig { enabled: boolean; bot_token: string; chat_id: string; bot_token_set?: boolean }
export interface SlackConfig { enabled: boolean; webhook_url: string; webhook_url_set?: boolean }
export interface NtfyConfig { enabled: boolean; server: string; topic: string; priority: string }
export interface EmailConfig {
  enabled: boolean; host: string; port: number; username: string; password: string;
  use_tls: boolean; to: string; password_set?: boolean;
}
export interface WebhookConfig { enabled: boolean; url: string; url_set?: boolean }

export interface NotificationConfig {
  enabled: boolean;
  notify_on_recovery: boolean;
  telegram: TelegramConfig;
  slack: SlackConfig;
  ntfy: NtfyConfig;
  email: EmailConfig;
  webhook: WebhookConfig;
}

export interface NotificationLogEntry {
  id: number; ts: number; channel: string; target: string; kind: string;
  message: string; ok: number; detail: string;
}

export interface NotificationsResponse { config: NotificationConfig; log: NotificationLogEntry[] }
export interface TestResult { channel: string; ok: boolean; detail: string }

export const fetchNotifications = () => get<NotificationsResponse>("/api/notifications");
export const updateNotifications = (cfg: Partial<NotificationConfig>) =>
  send<NotificationsResponse>("PUT", "/api/notifications", cfg);
export const testNotification = (channel: ChannelId) =>
  send<TestResult>("POST", "/api/notifications/test", { channel });

// --- Subnet discovery ---

export interface OpenPort {
  port: number;
  protocol: string;
  service: string | null;
  product: string | null;
  version: string | null;
}

export interface DiscoveredHost {
  ip: string;
  hostname: string | null;
  latency_ms: number | null;
  scan_id: number;
  first_seen: number;
  last_seen: number;
  monitored?: boolean;
  open_ports?: OpenPort[];
  os_guess?: string | null;
  deep_scanned_at?: number | null;
}

export type ScanStatus = "running" | "done" | "cancelled" | "partial" | "error";

export interface ScanState {
  id: number;
  cidr: string;
  status: ScanStatus;
  total: number;
  scanned: number;
  found: number;
  started_at: number;
  finished_at: number | null;
  error: string | null;
  concurrency?: number;
  timeout?: number;
}

export interface DeepScanOptions {
  top_ports: number;
  service_detection: boolean;
  os_detection: boolean;
  timing: number;
}

export interface DeepScanState {
  id: number;
  cidr: string;
  status: ScanStatus;
  total: number;
  scanned: number;
  found: number;
  started_at: number;
  finished_at: number | null;
  error: string | null;
  mode: "nmap" | "mock";
  options: DeepScanOptions;
  timeout: number;
  scope: "range" | "hosts";
}

export interface CDPNeighbor {
  id: number;
  device: string;
  local_port: string;
  neighbor_device: string;
  neighbor_port: string;
  neighbor_ip: string | null;
  platform: string;
  version: string;
  capabilities: string[];
  seen_at: number;
}

export interface CDPState {
  id: number;
  device: string;
  status: ScanStatus;
  found: number;
  total: number;
  scanned: number;
  started_at: number;
  finished_at: number | null;
  error: string | null;
  mode: "snmp" | "mock";
  port: number;
}

export interface LLDPNeighbor {
  id: number;
  device: string;
  local_port: string;
  neighbor_device: string;
  neighbor_port: string;
  neighbor_ip: string | null;
  chassis_id: string;
  sys_desc: string;
  capabilities: string[];
  seen_at: number;
}

export interface LLDPState {
  id: number;
  device: string;
  status: ScanStatus;
  found: number;
  total: number;
  scanned: number;
  started_at: number;
  finished_at: number | null;
  error: string | null;
  mode: "snmp" | "mock";
  port: number;
}

export interface DiscoveryResponse {
  scan: ScanState | null;
  hosts: DiscoveredHost[];
  deep_scan: DeepScanState | null;
  nmap_available: boolean;
  cdp: CDPState | null;
  cdp_neighbors: CDPNeighbor[];
  lldp: LLDPState | null;
  lldp_neighbors: LLDPNeighbor[];
}

export interface SavedRange {
  id: string;
  label: string;
  cidr: string;
  hosts: number;
  private: boolean;
}

export interface SavedRangeInput {
  id?: string;
  label?: string;
  cidr: string;
}

export const fetchSavedRanges = () => get<{ ranges: SavedRange[]; rev: number }>("/api/discovery/ranges");
export const saveSavedRanges = (list: SavedRangeInput[], baseRev: number) =>
  send<{ ranges: SavedRange[]; rev: number }>("PUT", "/api/discovery/ranges", { ranges: list, base_rev: baseRev });

export const fetchDiscovery = () => get<DiscoveryResponse>("/api/discovery");
export const startDiscovery = (cidr: string, concurrency?: number, timeout?: number, allowPublic?: boolean) =>
  send<ScanState>("POST", "/api/discovery", { cidr, concurrency, timeout, allow_public: allowPublic });
export const cancelDiscovery = () => send<ScanState | null>("POST", "/api/discovery/cancel");
export const startDeepScan = (cidr: string, opts: {
  top_ports?: number; service_detection?: boolean; os_detection?: boolean;
  timing?: number; mock?: boolean; timeout?: number; allow_public?: boolean;
  hosts?: string[];
}) => send<DeepScanState>("POST", "/api/discovery/deepscan", { cidr, ...opts });
export const cancelDeepScan = () => send<DeepScanState | null>("POST", "/api/discovery/deepscan/cancel");
export const clearDiscovered = () => send<{ hosts: DiscoveredHost[] }>("DELETE", "/api/discovery/hosts");
export const restoreDiscovered = (hosts: DiscoveredHost[]) =>
  send<{ restored: number }>("POST", "/api/discovery/hosts/restore", { hosts });
export const deleteDiscovered = (ip: string) =>
  send<{ host: DiscoveredHost }>("DELETE", `/api/discovery/hosts/${encodeURIComponent(ip)}`);

export interface ScanHost { ip: string; hostname: string | null; latency_ms: number | null }
export interface ScanRecord extends ScanState {
  concurrency: number;
  timeout: number;
  host_count: number;
}
export interface ScanDetail extends ScanRecord { hosts: ScanHost[] }

export const fetchScanHistory = (limit = 50) =>
  get<{ scans: ScanRecord[]; total: number }>(`/api/discovery/scans?limit=${limit}`);
export const fetchScanDetail = (id: number) => get<ScanDetail>(`/api/discovery/scans/${id}`);
export const deleteScan = (id: number) => send<{ scan: ScanDetail }>("DELETE", `/api/discovery/scans/${id}`);
export const clearScanHistory = () => send<{ scans: ScanDetail[] }>("DELETE", "/api/discovery/scans");
export const restoreScanHistory = (scans: ScanDetail[]) =>
  send<{ restored: number }>("POST", "/api/discovery/scans/restore", { scans });
export const startCDP = (device: string, opts: {
  community?: string; port?: number; mock?: boolean; timeout?: number; allow_public?: boolean;
}) => send<CDPState>("POST", "/api/discovery/cdp", { device, ...opts });
export const cancelCDP = () => send<CDPState | null>("POST", "/api/discovery/cdp/cancel");
export const clearCDP = () => send<{ neighbors: CDPNeighbor[] }>("DELETE", "/api/discovery/cdp/neighbors");
export const restoreCDP = (neighbors: CDPNeighbor[]) =>
  send<{ restored: number }>("POST", "/api/discovery/cdp/neighbors/restore", { neighbors });
export const startLLDP = (device: string, opts: {
  community?: string; port?: number; mock?: boolean; timeout?: number; allow_public?: boolean;
}) => send<LLDPState>("POST", "/api/discovery/lldp", { device, ...opts });
export const cancelLLDP = () => send<LLDPState | null>("POST", "/api/discovery/lldp/cancel");
export const clearLLDP = () => send<{ neighbors: LLDPNeighbor[] }>("DELETE", "/api/discovery/lldp/neighbors");
export const restoreLLDP = (neighbors: LLDPNeighbor[]) =>
  send<{ restored: number }>("POST", "/api/discovery/lldp/neighbors/restore", { neighbors });

// --- Topology / rack map ---

export type TopoNodeType =
  | "router" | "switch" | "firewall" | "server" | "cloud" | "ap" | "host" | "service" | "generic";
export type TopoLinkKind = "ethernet" | "fiber" | "wireless" | "logical";
export type TopoStatus = "up" | "down" | "unknown";
export type InventoryField = "site" | "vlan" | "role" | "owner" | "serial_number" | "notes";
export type DeviceInventory = Partial<Record<InventoryField, string>>;

export interface TopoNode {
  id: string;
  label: string;
  type: TopoNodeType;
  target?: string | null;
  address?: string;
  x: number;
  y: number;
  meta?: Record<string, unknown>;
  inventory?: DeviceInventory;
  status?: TopoStatus;
  latency_ms?: number | null;
}

export interface TopoLink {
  id: string;
  source: string;
  target: string;
  label?: string;
  kind: TopoLinkKind;
  speed?: string;
}

export interface TopoGraph { nodes: TopoNode[]; links: TopoLink[] }

export interface TopologyBaseline { id: number; name: string; created_at: number }
export interface TopologyChange {
  kind: "device" | "link";
  action: "added" | "removed" | "changed";
  before: Record<string, unknown> | null;
  after: Record<string, unknown> | null;
  fields: string[];
}
export interface TopologyComparison {
  baseline: TopologyBaseline;
  compared_at: number;
  changes: TopologyChange[];
}

export const fetchTopologyBaselines = () => get<TopologyBaseline[]>("/api/topology/baselines");
export const saveTopologyBaseline = (name: string) =>
  send<TopologyBaseline>("POST", "/api/topology/baselines", { name });
export const compareTopologyBaseline = (id: number) =>
  get<TopologyComparison>(`/api/topology/baselines/${id}/compare`);

export const fetchTopology = () => get<TopoGraph>("/api/topology");
export const saveTopology = (g: TopoGraph) => send<TopoGraph>("PUT", "/api/topology", g);
export const autoTopology = (includeDiscovered = false) =>
  send<TopoGraph>("POST", "/api/topology/auto", { include_discovered: includeDiscovered });
export const clearTopology = () => send<TopoGraph>("DELETE", "/api/topology");

export interface NeighborImportResult {
  nodes_added: number;
  links_added: number;
  already_present: number;
  devices: number;
  graph: TopoGraph;
}

/** Place discovered neighbors on the map; omit `ids` to import the whole table. */
export const importNeighbors = (protocol: "cdp" | "lldp", ids?: number[]) =>
  send<NeighborImportResult>("POST", "/api/topology/neighbors", { protocol, ids });
