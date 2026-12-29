export const SESSION_EXPIRED = "aurora-session-expired";

export type AccountRole = "admin" | "operator" | "viewer";
export interface AuroraAccount {
  id: number;
  username: string;
  role: AccountRole;
  enabled: boolean;
  created_at: number;
}

export async function fetchSession(signal?: AbortSignal): Promise<AuroraAccount | null> {
  const response = await fetch("/api/auth/session", { cache: "no-store", signal });
  if (response.status === 401) return null;
  if (!response.ok) throw new Error("Could not reach Aurora’s sign-in service.");
  return response.json();
}

export const signIn = (username: string, password: string) =>
  send<AuroraAccount>("POST", "/api/auth/login", { username, password });
export const fetchSetupStatus = (signal?: AbortSignal) =>
  get<{ required: boolean }>("/api/auth/setup", signal);
export const createFirstAdmin = (code: string, password: string) =>
  send<AuroraAccount>("POST", "/api/auth/setup", { code, password });
export const signOut = () => send<void>("POST", "/api/auth/logout");
export const changeOwnPassword = (current_password: string, password: string) =>
  send<void>("PUT", "/api/auth/password", { current_password, password });
export const fetchAccounts = (signal?: AbortSignal) => get<AuroraAccount[]>("/api/auth/users", signal);
export const createAccount = (username: string, password: string, role: AccountRole) =>
  send<AuroraAccount>("POST", "/api/auth/users", { username, password, role });
export const updateAccountAccess = (id: number, role: AccountRole, enabled: boolean) =>
  send<AuroraAccount>("PUT", `/api/auth/users/${id}`, { role, enabled });
export const resetAccountPassword = (id: number, password: string) =>
  send<void>("PUT", `/api/auth/users/${id}/password`, { password });

function reportExpired(response: Response, path: string) {
  if (response.status === 401 && !path.startsWith("/api/auth/") && typeof window !== "undefined") {
    window.dispatchEvent(new Event(SESSION_EXPIRED));
  }
}

export interface NeighborInterface { name: string; address: string; subnet: string }
export interface LocalNeighbor {
  mac: string;
  ip: string | null;
  identity: string;
  platform: string;
  board: string;
  version: string;
  interface: string;
  protocols?: ("CDP" | "LLDP" | "MNDP")[];
}
export interface LocalNeighborResult {
  network: NeighborInterface;
  checked_at: number;
  neighbors: LocalNeighbor[];
  limit_reached: boolean;
  warnings?: string[];
}
export const fetchLocalNeighbors = (signal?: AbortSignal) =>
  get<{ enabled: boolean; interfaces: NeighborInterface[]; listen_seconds: number; result: LocalNeighborResult | null }>("/api/discovery/neighbors", signal);
export const findLocalNeighbors = ({ name, address }: NeighborInterface) =>
  send<LocalNeighborResult>("POST", "/api/discovery/neighbors", { name, address, authorized: true });

export interface WorkspaceBackupStatus {
  folder: string;
  backups: string[];
  restored_workspace: boolean;
  restart_required: boolean;
  original_selected: boolean;
}

const WORKSPACE_BACKUPS = "/api/workspace-backups";
export const fetchWorkspaceBackups = (signal?: AbortSignal) =>
  get<WorkspaceBackupStatus>(WORKSPACE_BACKUPS, signal);
export const createWorkspaceBackup = () =>
  send<WorkspaceBackupStatus & { filename: string }>("POST", WORKSPACE_BACKUPS);
export const stageWorkspaceRestore = (filename: string) =>
  send<WorkspaceBackupStatus>("POST", `${WORKSPACE_BACKUPS}/restore`, { filename });
export const selectOriginalWorkspace = () =>
  send<WorkspaceBackupStatus>("POST", `${WORKSPACE_BACKUPS}/original`);

export type TargetType = "ping" | "http" | "host" | "snmp" | "service" | "vmware" | "ilo";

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

/** What a hypervisor poll adds to a sample: the vSphere object it read, plus its state. */
export interface VmwareExtra {
  kind: "vm" | "host";
  mode?: string;
  moid: string;
  hypervisor?: string;
  vm_name?: string;
  host?: string;
  host_moid?: string;
  connection_state?: string;
  maintenance?: boolean;
  power_state?: string;
  guest_state?: string;
  guest_hostname?: string;
  guest_os?: string;
  tools_status?: string;
  tools_running?: string;
  ip?: string;
  ips?: string[];
  cpu_pct?: number | null;
  cpu_cores?: number | null;
  cpu_mhz?: number | null;
  cpu_usage_ghz?: number | null;
  cpu_usage_mhz?: number | null;
  cpu_capacity_ghz?: number | null;
  mem_pct?: number | null;
  mem_mb?: number | null;
  mem_usage_mb?: number | null;
  mem_total_mb?: number | null;
  ballooned_mb?: number | null;
  swapped_mb?: number | null;
  compressed_mb?: number | null;
  vm_count?: number | null;
  uptime_seconds?: number | null;
  version?: string;
  build?: string;
  model?: string;
  datastore?: string;
  tools_warning?: string;
  error?: string;
  error_kind?: string;
  hint?: string;
}

export interface IloExtra {
  kind: "ilo";
  mode?: "mock" | "redfish" | "snmp";
  health?: string;
  health_rollup?: string;
  power_state?: string;
  hostname?: string;
  system_model?: string;
  serial_number?: string;
  sku?: string;
  ilo_model?: string;
  ilo_firmware?: string;
  cpu_model?: string;
  cpu_count?: number | null;
  cpu_core_count?: number | null;
  cpu_thread_count?: number | null;
  cpu_max_speed_mhz?: number | null;
  cpu_status?: string[];
  memory_total_gib?: number | null;
  max_temperature_c?: number | null;
  inlet_temperature_c?: number | null;
  temperatures?: { locale?: string; location: string; celsius: number | null; condition: string }[];
  fan_count?: number | null;
  healthy_fan_count?: number | null;
  max_fan_percent?: number | null;
  fans?: { location: string; condition: string; rpm?: number | null }[];
  power_watts?: number | null;
  power_source?: "power_supplies";
  power_capacity_watts?: number | null;
  power_supplies?: { location?: string; condition: string; capacity_watts?: number | null; used_watts?: number | null }[];
  host_os?: string;
  host_os_version?: string;
  sys_descr?: string;
  uptime_seconds?: number | null;
  redfish_version?: string;
  warnings?: string[];
  error?: string;
  error_kind?: string;
  hint?: string;
}

export interface Sample {
  ts: number;
  up: number;
  latency_ms: number | null;
  status_code: number | null;
  cpu: number | null;
  mem: number | null;
  extra?: SnmpExtra | ServiceExtra | VmwareExtra | IloExtra | null;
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

export interface VmwareConfig {
  /** The object is read through the endpoint's session, so address is the ESXi/vCenter host. */
  kind?: "vm" | "host";
  moid?: string;
  instance_uuid?: string;
  hypervisor?: string;
  vm_name?: string;
}

export interface IloConfig {
  transport?: "mock" | "redfish" | "snmp";
  username?: string;
  password?: string;
  port?: number;
  tls_pin?: string;
  timeout?: number;
}

export interface Target extends Omit<SnmpConfig, "transport">, VmwareConfig, Omit<IloConfig, "transport"> {
  name: string;
  type: TargetType;
  address: string;
  transport?: "mock" | "pysnmp" | "redfish" | "snmp";
  community_set?: boolean;
  v3_auth_key_set?: boolean;
  v3_priv_key_set?: boolean;
  password_set?: boolean;
  latest: Sample | null;
  paused?: boolean;
}

export interface TargetInput extends Omit<SnmpConfig, "transport">, VmwareConfig, Omit<IloConfig, "transport"> {
  name: string;
  type: TargetType;
  address: string;
  transport?: "mock" | "pysnmp" | "redfish" | "snmp";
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
  acknowledged_by?: string | null;
  acknowledged_at?: number | null;
  notification_muted?: number;
}

async function get<T>(path: string, signal?: AbortSignal): Promise<T> {
  const res = await fetch(path, { cache: "no-store", signal });
  reportExpired(res, path);
  if (!res.ok) throw new Error(`API ${path} -> ${res.status}`);
  return res.json() as Promise<T>;
}

async function send<T>(method: string, path: string, body?: unknown): Promise<T> {
  const res = await fetch(path, {
    method,
    headers: body !== undefined ? { "Content-Type": "application/json" } : undefined,
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
  reportExpired(res, path);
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

// Older SNMP samples can contain a zero aggregate alongside valid per-supply
// measurements. Interpret those readings on display without rewriting history.
function normalizeIloSample(sample: Sample): Sample {
  const extra = sample.extra as IloExtra | null | undefined;
  if (extra?.kind !== "ilo" || extra.mode !== "snmp" || extra.power_source || extra.power_watts !== 0) return sample;
  const watts = extra.power_supplies?.map((supply) => supply.used_watts) ?? [];
  if (!watts.some((value) => typeof value === "number" && value > 0)) return sample;
  if (!watts.every((value): value is number => typeof value === "number" && Number.isFinite(value) && value >= 0)) {
    return { ...sample, extra: { ...extra, power_watts: null } };
  }
  return { ...sample, extra: { ...extra, power_watts: watts.reduce((total, value) => total + value, 0), power_source: "power_supplies" } };
}

export const fetchTargets = () => get<Target[]>("/api/targets").then((targets) => targets.map((target) =>
  target.type === "ilo" && target.latest ? { ...target, latest: normalizeIloSample(target.latest) } : target));
export const setTargetPaused = (name: string, paused: boolean) =>
  send<{ paused: boolean }>("PATCH", `/api/targets/${encodeURIComponent(name)}/monitoring`, { paused });
export const fetchAlerts = () => get<{ active: Alert[]; recent: Alert[] }>("/api/alerts");
export const acknowledgeAlert = (id: number, operator: string) =>
  send<Alert>("POST", `/api/alerts/${id}/acknowledge`, { operator });

export interface MaintenanceWindow {
  id: number;
  target: string | null;
  starts_at: number;
  ends_at: number;
  reason: string;
}
export const fetchMaintenance = () => get<MaintenanceWindow[]>("/api/maintenance");
export const createMaintenance = (window: Omit<MaintenanceWindow, "id">) =>
  send<{ id: number }>("POST", "/api/maintenance", window);
export const endMaintenance = (id: number) => send<void>("DELETE", `/api/maintenance/${id}`);

export interface ProbeObservation {
  local?: boolean;
  last_success?: number | null;
  source_ip?: string | null;
  reason?: string | null;
  location: string;
  observed_at: number | null;
  up: number | null;
  latency_ms: number | null;
  stale: boolean;
}
export const fetchProbeObservations = (target: string) =>
  get<ProbeObservation[]>(`/api/probe-observations?include_local=true&target=${encodeURIComponent(target)}`);

export const PORT_ROLES = ["WAN", "LAN", "PPPoE", "VPN", "Uplink", "Trunk", "Management", "Other"] as const;
export type PortRole = (typeof PORT_ROLES)[number];

export interface SwitchPort {
  role: PortRole | null;
  traffic_alerts: boolean;
  watched: boolean;
  monitor_target: string | null;
  key: string;
  name: string;
  note: string;
  last_seen: number | null;
  interface_sample_at: number | null;
  speed_bps: number | null;
  oper_status: "up" | "down" | null;
  neighbors: { protocol: string; device: string; port: string; address: string | null; seen_at: number }[];
}
export const fetchSwitchDevices = () => get<string[]>("/api/switch-ports/devices");
export const fetchSwitchPorts = (device: string) =>
  get<SwitchPort[]>(`/api/switch-ports?device=${encodeURIComponent(device)}`);
export const saveSwitchPortNote = (device: string, port: string, note: string) =>
  send<void>("PUT", "/api/switch-ports/note", { device, port, note });
export const fetchHistory = (name: string, minutes = 60) =>
  get<{ target: string; minutes: number; samples: Sample[] }>(
    `/api/targets/${encodeURIComponent(name)}/history?minutes=${minutes}`,
  ).then((history) => ({ ...history, samples: history.samples.map(normalizeIloSample) }));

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
  collector?: string;
  source_ip?: string | null;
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

export const snmpQuery = (name: string, oid: string, mode: "get" | "walk", maxRows?: number, diagnostics = false) =>
  send<SnmpQueryResult>("POST", `/api/targets/${encodeURIComponent(name)}/snmp/query`,
    { oid, mode, max_rows: maxRows, diagnostics });

export interface IloCertificate {
  ok: boolean;
  address: string;
  port: number;
  sha256: string;
  display: string;
  algorithm: string;
  bytes: number;
  pem: string;
  tls_version: string;
}

export const inspectIloCertificate = (address: string, port = 443, timeout = 5) =>
  send<IloCertificate>("POST", "/api/targets/ilo/certificate", { address, port, timeout });

export interface IloProbeInput {
  device: string;
  approach: "snmp" | "redfish";
  community?: string;
  protocol?: SnmpProtocol;
  v3_user?: string;
  v3_auth_protocol?: SnmpAuthProtocol;
  v3_auth_key?: string;
  v3_priv_protocol?: SnmpPrivProtocol;
  v3_priv_key?: string;
  port?: number;
  username?: string;
  password?: string;
  tls_pin?: string;
  mock?: boolean;
  timeout?: number;
  allow_public?: boolean;
}

export interface IloProbeResult {
  device: string;
  approach: "snmp" | "redfish";
  mock: boolean;
  up: boolean;
  latency_ms: number | null;
  cpu: number | null;
  mem: number | null;
  extra: IloExtra | null;
}

/** Read one iLO without saving anything; promote with createTarget afterwards. */
export const probeIlo = (p: IloProbeInput) =>
  send<IloProbeResult>("POST", "/api/discovery/ilo", p);

export const createTarget = (t: TargetInput) => send<Target>("POST", "/api/targets", t);
export const updateTarget = (name: string, t: TargetInput) =>
  send<Target>("PUT", `/api/targets/${encodeURIComponent(name)}`, t);
export const deleteTarget = (name: string) => send<void>("DELETE", `/api/targets/${encodeURIComponent(name)}`);
/** Undo a delete server-side, so write-only SNMP credentials come back too. */
/** Undo a delete. `history` is how many record rows came back with the device: the server
 *  buffers them only briefly, so 0 means the device is back and its chart is not. */
export const restoreTarget = (name: string) =>
  send<Target & { history?: number }>("POST", `/api/targets/${encodeURIComponent(name)}/restore`);

export interface TargetHistoryResult {
  target: string;
  samples: number;
  alerts: number;
  rollups: number;
}

/** Clear one device's record and keep the device itself. */
export const clearTargetHistory = (name: string) =>
  send<TargetHistoryResult>("POST", `/api/targets/${encodeURIComponent(name)}/history/clear`);
export const restoreTargetHistory = (name: string) =>
  send<{ target: string; restored: number }>(
    "POST", `/api/targets/${encodeURIComponent(name)}/history/restore`);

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

export interface CensusLease {
  ip: string; mac: string; hostname: string; owner: string;
  change: "baseline" | "new" | "moved" | "ambiguous" | "unchanged" | "returned";
  previous_ip: string | null;
}
export interface CensusSnapshot { range: string; imported_at: number | null; leases: CensusLease[] }
export const fetchCensus = (range: string, signal?: AbortSignal) =>
  get<CensusSnapshot>(`/api/discovery/census?range=${encodeURIComponent(range)}`, signal);
export const importCensus = (range: string, csv: string) =>
  send<CensusSnapshot>("POST", "/api/discovery/census", { range, csv });
export const saveCensusOwner = (range: string, mac: string, owner: string) =>
  send<CensusSnapshot>("PUT", "/api/discovery/census/owner", { range, mac, owner });

interface CableLocation { device: string; port: string; seen_at: number }
export interface CableHistory {
  captured_at: number | null;
  neighbors: number;
  moves: { name: string; before: CableLocation; after: CableLocation }[];
}
export const fetchCableHistory = (signal?: AbortSignal) => get<CableHistory>("/api/discovery/cable-moves", signal);
export const captureCableHistory = () => send<CableHistory>("POST", "/api/discovery/cable-moves");

export interface DiscoveryCoverageRow {
  range: string; label: string; total: number; swept: number; last_sweep: number | null;
  sweep_seen: number; dhcp_seen: number; neighbor_seen: number; observed: number;
}
export const fetchDiscoveryCoverage = (range: string, signal?: AbortSignal) =>
  get<DiscoveryCoverageRow[]>(`/api/discovery/coverage?range=${encodeURIComponent(range)}`, signal);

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
  is_mock?: number;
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
  is_mock?: number;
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
export type SweepComparison = Record<"new" | "seen_again" | "not_seen", ScanHost[]>;
export const compareSweeps = (earlier: number, later: number) =>
  get<SweepComparison>(`/api/discovery/scans/${later}/compare?earlier=${earlier}`);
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

// --- Hypervisor monitoring (ESXi / vCenter, read-only over the vSphere API) ---

export interface HypervisorHost {
  moid: string;
  name: string;
  connection_state: string;
  maintenance: boolean;
  product: string;
  api_type: string;
  version: string;
  build: string;
  model: string;
  vendor: string;
  cpu_packages: number | null;
  cpu_cores: number | null;
  cpu_threads: number | null;
  cpu_mhz: number | null;
  cpu_capacity_ghz: number | null;
  cpu_usage_mhz: number | null;
  cpu_usage_ghz: number | null;
  cpu_pct: number | null;
  mem_total_mb: number | null;
  mem_usage_mb: number | null;
  mem_pct: number | null;
  ballooned_mb: number | null;
  swapped_mb: number | null;
  compressed_mb: number | null;
  uptime_seconds: number | null;
  vm_moids: string[];
  vm_count: number;
}

export interface HypervisorVm {
  moid: string;
  instance_uuid: string;
  name: string;
  host: string;
  host_moid: string;
  power_state: string;
  connection_state: string;
  template: boolean;
  guest_os: string;
  guest_state: string;
  guest_hostname: string;
  ips: string[];
  tools_status: string;
  tools_running: string;
  cpu_cores: number | null;
  cpu_usage_mhz: number | null;
  cpu_pct: number | null;
  mem_mb: number | null;
  mem_usage_mb: number | null;
  mem_pct: number | null;
  ballooned_mb: number | null;
  swapped_mb: number | null;
  compressed_mb: number | null;
  uptime_seconds: number | null;
  committed_gb: number | null;
  datastores: string[];
  datastore: string;
}

export interface HypervisorDatastore {
  moid: string;
  name: string;
  type: string;
  forecast?: { window_days: number; samples: number; growth_gb_day: number; days_left: number | null };
  capacity_gb: number | null;
  free_gb: number | null;
  used_gb: number | null;
  used_pct: number | null;
  accessible: boolean;
}

export interface HypervisorAbout {
  api_type?: string;
  name?: string;
  full_name?: string;
  vendor?: string;
  version?: string;
  build?: string;
  instance_uuid?: string;
}

export interface HypervisorInventory {
  collected_at: number;
  api_type: string;
  about: HypervisorAbout;
  hosts: HypervisorHost[];
  vms: HypervisorVm[];
  datastores: HypervisorDatastore[];
  stats: {
    hosts: number;
    vms: number;
    powered_on: number;
    powered_off: number;
    templates: number;
    datastores: number;
    storage_used_gb: number;
    cpu_cores: number;
    cpu_threads: number;
    mem_total_mb: number;
    mem_usage_mb: number;
  };
  monitored?: Record<string, string>;
}

/** The stored endpoint. `password` is always blank; `password_set` says whether one is held. */
export interface HypervisorConnection {
  host: string;
  port: number;
  user: string;
  password?: string;
  password_set?: boolean;
  pin?: string;
  pin_approved_at?: number;
  mode: "live" | "mock";
  monitor_hosts?: boolean;
  api_type?: string;
  product?: string;
  version?: string;
  build?: string;
  connected_at?: number;
}

export interface HypervisorRefresh {
  id: number;
  host: string;
  status: ScanStatus;
  phase: string;
  mode: "live" | "mock";
  hosts: number;
  vms: number;
  api_type: string;
  started_at: number;
  finished_at: number | null;
  error: string | null;
  error_kind?: string;
  hint?: string;
}

export interface HypervisorState {
  configured: boolean;
  connected: boolean;
  detected: string;
  mode: string;
  connection: HypervisorConnection | null;
  refresh: HypervisorRefresh | null;
  inventory: HypervisorInventory | null;
  monitored: Record<string, string>;
}

/** One of three shapes: connected, waiting for a fingerprint approval, or a diagnosis. */
export interface HypervisorConnectResult {
  status: "connected" | "needs_approval" | "failed";
  detected?: string;
  connection?: HypervisorConnection;
  about?: HypervisorAbout;
  inventory?: HypervisorInventory;
  host?: string;
  port?: number;
  fingerprint?: string;
  sha256?: string;
  algorithm?: string;
  tls_version?: string;
  certificate_pem?: string;
  error?: string;
  error_kind?: string;
  hint?: string;
}

export interface HypervisorMonitorResult {
  created: string[];
  updated: string[];
  refused: string[];
  targets: string[];
}

export interface HypervisorDisconnectResult {
  connection: HypervisorConnection | null;
  targets: { name: string; type: string; address: string; kind?: string; moid?: string }[];
  remove_targets: boolean;
}

export const fetchHypervisor = () => get<HypervisorState>("/api/vmware");
export const connectHypervisor = (opts: {
  host: string; port?: number | null; user?: string; password?: string;
  approve?: string | null; mock?: boolean; monitor_hosts?: boolean;
}) => send<HypervisorConnectResult>("POST", "/api/vmware/connect", opts);
export const refreshHypervisor = (mock?: boolean) =>
  send<HypervisorRefresh>("POST", "/api/vmware/refresh", { mock });
export const cancelHypervisorRefresh = () =>
  send<HypervisorRefresh | null>("POST", "/api/vmware/refresh/cancel");
export const monitorHypervisorVms = (moids: string[]) =>
  send<HypervisorMonitorResult>("POST", "/api/vmware/vms/monitor", { moids });

export interface HypervisorHostMonitorResult {
  created: string[];
  existing: string[];
  refused: string[];
  targets: string[];
}

export interface HypervisorUnmonitorResult {
  removed: string[];
  refused: string[];
  targets: string[];
}

export const monitorHypervisorHosts = (moids: string[]) =>
  send<HypervisorHostMonitorResult>("POST", "/api/vmware/hosts/monitor", { moids });
/** Stop monitoring hypervisor objects: their targets go, the vSphere objects never do. */
export const unmonitorHypervisor = (moids: string[]) =>
  send<HypervisorUnmonitorResult>("POST", "/api/vmware/unmonitor", { moids });
export const disconnectHypervisor = (removeTargets = true) =>
  send<HypervisorDisconnectResult>("DELETE", `/api/vmware?remove_targets=${removeTargets}`);
/** Undo a disconnect server-side — the tombstone holds the vSphere password, so it never travels. */
export const restoreHypervisor = () =>
  send<{ restored: number; targets: number }>("POST", "/api/vmware/restore");

// --- Topology / rack map ---

export type TopoNodeType =
  | "router" | "switch" | "firewall" | "server" | "cloud" | "ap" | "host" | "service" | "generic";
export type TopoLinkKind = "ethernet" | "fiber" | "wireless" | "logical";
export type TopoStatus = "up" | "down" | "paused" | "unknown";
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

export interface TopoGraph { nodes: TopoNode[]; links: TopoLink[]; revision?: number }

export type ReplayPortStatus = "up" | "down" | "unknown";
export interface ReplayPort { key: string; role: string; status: ReplayPortStatus }
export interface ReplayTarget { name: string; address: string; status: TopoStatus; ports: ReplayPort[] }

export type ReplayEvent = { ts: number; target: string } & (
  | { type: "target"; status: TopoStatus }
  | { type: "port"; port: string; role: string; status: ReplayPortStatus }
  | { type: "alert"; kind: string; message: string }
);

export interface IncidentReplay { start: number; end: number; targets: ReplayTarget[]; events: ReplayEvent[] }
export const fetchIncidentReplay = (signal: AbortSignal) =>
  get<IncidentReplay>("/api/topology/replay", signal);

export interface MonitoredService {
  id: number; name: string; owner: string; archived: number; targets: string[];
}
export type ServiceInput = Pick<MonitoredService, "name" | "owner" | "targets">;
export const fetchServices = (signal?: AbortSignal) => get<MonitoredService[]>("/api/topology/services", signal);
export const saveService = (id: number | null, service: ServiceInput) => id == null
  ? send<MonitoredService[]>("POST", "/api/topology/services", service)
  : send<MonitoredService[]>("PUT", `/api/topology/services/${id}`, service);
export const archiveService = (id: number, archived: boolean) =>
  send<MonitoredService[]>("PUT", `/api/topology/services/${id}/archived`, { archived });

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
export const compareTopologyBaseline = (id: number, site?: string) =>
  get<TopologyComparison>(`/api/topology/baselines/${id}/compare${site ? `?site=${encodeURIComponent(site)}` : ""}`);
/** A deleted baseline comes back whole so the undo can put the exact map back. */
export type DeletedTopologyBaseline = TopologyBaseline & { graph: TopoGraph };
export const deleteTopologyBaseline = (id: number) =>
  send<DeletedTopologyBaseline>("DELETE", `/api/topology/baselines/${id}`);
export const restoreTopologyBaselines = (rows: DeletedTopologyBaseline[]) =>
  send<{ restored: number }>("POST", "/api/topology/baselines/restore", { baselines: rows });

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

export interface HardwareEvent { time: string; source: string; message: string }
export const readHardwareEvents = (name: string) =>
  send<{ events: HardwareEvent[] }>("POST", `/api/targets/${encodeURIComponent(name)}/hardware-events`, {});

export interface MonitoringProfile {
  name: string; failures: number; latency: number; utilization: number; mbps: number; duration: number;
}
export interface Profiles { profiles: MonitoringProfile[]; assignments: Record<string,string> }
export const getProfiles = () => get<Profiles>("/api/monitoring-profiles");
export const saveProfile = (profile: MonitoringProfile) => send<Profiles>("PUT", "/api/monitoring-profiles", profile);
export const assignProfile = (profile: string | null, targets: string[]) =>
  send<Profiles>("PUT", "/api/monitoring-profiles/assignment", {profile, targets});
export const watchPort = (device: string, target: string, port: string, enabled: boolean, role?: PortRole, traffic_alerts?: boolean) =>
  send<void>("PUT", "/api/switch-ports/watch", {device, target, port, enabled, role, traffic_alerts});

export const ISP_PROVIDERS = ["TCI", "Shatel", "Asiatech", "Pishgaman", "Irancell", "Other"] as const;
export const CALENDAR_CATEGORIES = {
  internet: "Internet subscription",
  vpn: "VPN subscription",
  internal: "Internal apps",
} as const;
export type CalendarCategory = keyof typeof CALENDAR_CATEGORIES;
export interface CalendarEntry {
  auto_refresh?: boolean;
  refresh_status?: "current" | "sign_in" | "failed";
  pinned?: boolean;
  total_gb?: number | null;
  category: CalendarCategory;
  id: string;
  name: string;
  provider: string;
  starts_on?: string | null;
  notes?: string;
  expires_on: string;
  reset_on: string | null;
  remaining_gb: number | null;
  low_gb: number | null;
  checked_on: string | null;
  archived: boolean;
}
export const fetchCalendarEntries = () => get<CalendarEntry[]>("/api/calendar/entries");
export const saveCalendarEntry = ({id, ...data}: CalendarEntry) => id
  ? send<CalendarEntry>("PUT", `/api/calendar/entries/${encodeURIComponent(id)}`, data)
  : send<CalendarEntry>("POST", "/api/calendar/entries", data);
export const pinCalendarEntry = (id: string, pinned: boolean) =>
  send<CalendarEntry>("PATCH", `/api/calendar/entries/${encodeURIComponent(id)}/pin`, {pinned});

export const openTCISession = (entry_id?: string) =>
  send<{ session: string }>("POST", "/api/calendar/tci/session", { entry_id });
export const confirmTCISession = (session: string) =>
  send<void>("POST", "/api/calendar/tci/confirm", { session });
export const previewTCISession = (session: string) =>
  send<{ remaining_gb: number; persian_end_date: string }>("POST", "/api/calendar/tci/preview", { session });
export const closeTCISession = (session: string) =>
  send<void>("POST", "/api/calendar/tci/close", { session });
