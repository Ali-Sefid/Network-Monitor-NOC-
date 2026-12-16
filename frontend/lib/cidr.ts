// The CIDR / range rules the discovery backend enforces, mirrored so the UI can
// preview a range before saving or sweeping it. Keep in sync with app/discovery.py.

export const MAX_HOSTS = 1024;

// CDP/LLDP walk ~8-10 SNMP columns per device, so their device budget is far
// smaller than a ping sweep's. Keep in sync with MAX_DEVICES in app/cdp.py + lldp.py.
export const MAX_NEIGHBOR_DEVICES = 64;

export interface CidrInfo {
  network: string;
  hosts: number;
  private: boolean;
}

// ipaddress rejects leading zeros ("192.168.001.1"), so the preview must reject
// them too — otherwise the UI promises a range the backend will refuse.
const OCTET = "(?:0|[1-9]\\d{0,2})";
const CIDR_RE = new RegExp(`^(${OCTET})\\.(${OCTET})\\.(${OCTET})\\.(${OCTET})(?:/(\\d+))?$`);
const IP_RE = new RegExp(`^(${OCTET})\\.(${OCTET})\\.(${OCTET})\\.(${OCTET})$`);

// ipaddress.IPv4Network.is_private: a range counts as private only when it sits
// entirely inside one of these blocks, so the documentation and benchmarking
// nets are private too and 100.64/10 (CGNAT) is not.
const PRIVATE_BLOCKS: Array<[string, number]> = [
  ["0.0.0.0", 8], ["10.0.0.0", 8], ["127.0.0.0", 8], ["169.254.0.0", 16],
  ["172.16.0.0", 12], ["192.0.0.0", 24], ["192.0.0.170", 31], ["192.0.2.0", 24],
  ["192.168.0.0", 16], ["198.18.0.0", 15], ["198.51.100.0", 24],
  ["203.0.113.0", 24], ["240.0.0.0", 4], ["255.255.255.255", 32],
];

const toInt = (ip: string) => ip.split(".").reduce((n, o) => n * 256 + Number(o), 0);
export const formatIpv4 = (n: number) => `${(n >>> 24) & 255}.${(n >>> 16) & 255}.${(n >>> 8) & 255}.${n & 255}`;

export function parseIpv4Block(raw: string): { start: number; size: number; prefix: number } | null {
  const m = raw.trim().match(CIDR_RE);
  if (!m) return null;
  const parts = m.slice(1, 5).map(Number);
  const prefix = m[5] === undefined ? 32 : Number(m[5]);
  if (parts.some(part => part > 255) || prefix > 32) return null;
  const size = 2 ** (32 - prefix);
  const address = parts.reduce((value, part) => value * 256 + part, 0);
  return { start: Math.floor(address / size) * size, size, prefix };
}

const BLOCKS = PRIVATE_BLOCKS.map(([ip, bits]) => ({
  base: toInt(ip),
  mask: bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0,
  bits,
}));

const isPrivateInt = (n: number) => BLOCKS.some((b) => ((n & b.mask) >>> 0) === b.base);

function octets(ip: string): number[] | null {
  const m = ip.match(IP_RE);
  if (!m) return null;
  const o = m.slice(1).map(Number);
  return o.some((x) => x > 255) ? null : o;
}

export function parseIpv4Address(raw: string): number | null {
  const parts = octets(raw.trim());
  return parts ? parts.reduce((value, part) => value * 256 + part, 0) : null;
}

// A start-end range: full end address (192.168.200.1-192.168.200.10) or a
// last-octet shorthand (192.168.200.1-10). null when not a valid range.
function rangeBounds(raw: string): { start: number; end: number } | null {
  const v = raw.trim();
  const i = v.indexOf("-");
  if (i < 0) return null;
  const left = v.slice(0, i).trim();
  const right = v.slice(i + 1).trim();
  const lo = octets(left);
  if (!lo) return null;
  const start = lo.reduce((n, o) => n * 256 + o, 0);
  let end: number;
  if (right.includes(".")) {
    const ro = octets(right);
    if (!ro) return null;
    end = ro.reduce((n, o) => n * 256 + o, 0);
  } else {
    if (!/^\d+$/.test(right) || Number(right) > 255) return null;
    end = start - (start % 256) + Number(right);
  }
  if (start > end) return null;
  return { start, end };
}

export function parseCidr(raw: string): CidrInfo | null {
  const v = raw.trim();
  if (v.includes("-")) {
    const r = rangeBounds(v);
    if (!r) return null;
    const hosts = r.end - r.start + 1;
    if (hosts > MAX_HOSTS) return null;
    let priv = true;
    for (let n = r.start; n <= r.end; n++) {
      if (!isPrivateInt(n)) { priv = false; break; }
    }
    return { network: `${formatIpv4(r.start)}-${formatIpv4(r.end)}`, hosts, private: priv };
  }
  const block = parseIpv4Block(v);
  if (!block || block.size > MAX_HOSTS) return null;
  const { start: base, size, prefix: bits } = block;
  return {
    network: `${formatIpv4(base)}/${bits}`,
    hosts: bits >= 31 ? size : size - 2,
    private: BLOCKS.some((b) => b.bits <= bits && ((base & b.mask) >>> 0) === b.base),
  };
}

export function cidrProblem(raw: string): string | null {
  const v = raw.trim();
  if (!v) return "Enter a CIDR or range, e.g. 192.168.200.0/24 or 192.168.200.1-10";
  if (v.includes("-")) {
    const r = rangeBounds(v);
    if (r) {
      const hosts = r.end - r.start + 1;
      return hosts > MAX_HOSTS ? `Range too large — discovery caps at ${MAX_HOSTS} addresses` : null;
    }
    const i = v.indexOf("-");
    const left = v.slice(0, i).trim();
    const right = v.slice(i + 1).trim();
    if (!octets(left)) return "Range start must be a full IPv4 address, e.g. 192.168.200.1";
    const rightOk = right.includes(".")
      ? !!octets(right)
      : /^\d+$/.test(right) && Number(right) <= 255;
    if (!rightOk) return "Range end must be a full IPv4 address or a last octet 0–255, e.g. 192.168.200.10 or 10";
    return "Range start must not be after its end";
  }
  if (!CIDR_RE.test(v)) return "Use IPv4 CIDR (address/prefix) or a start–end range, e.g. 192.168.200.1-10";
  if (parseCidr(v)) return null;
  const [ip, prefix] = v.split("/");
  if (ip.split(".").some((o) => Number(o) > 255)) return "Each octet must be 0–255";
  if (Number(prefix) > 32) return "The prefix must be /0 – /32";
  return `Range too large — discovery caps at ${MAX_HOSTS} addresses, so use /22 or smaller`;
}

// Whether an address falls inside a CIDR or range (mirrors backend spec_contains).
export function containsAddress(spec: string, ip: string): boolean {
  const v = spec.trim();
  const o = octets(ip);
  if (!o) return false;
  const n = o.reduce((a, b) => a * 256 + b, 0);
  if (v.includes("-")) {
    const r = rangeBounds(v);
    return !!r && n >= r.start && n <= r.end;
  }
  const block = parseIpv4Block(v);
  return !!block && n >= block.start && n < block.start + block.size;
}

// Malformed input reads as private so the opt-in stays hidden and the backend
// delivers the real validation error.
export const isPrivateCidr = (raw: string) => parseCidr(raw)?.private ?? true;

export const addresses = (n: number) => `${n} ${n === 1 ? "address" : "addresses"}`;

// The sweep omits the network and broadcast addresses through /30.
export function sweepAddressKey(spec: string): string | null {
  const parsed = parseCidr(spec);
  if (!parsed) return null;
  const range = rangeBounds(parsed.network);
  if (range) return `${range.start}-${range.end}`;
  const [base, bits] = parsed.network.split("/");
  const start = toInt(base) + (Number(bits) < 31 ? 1 : 0);
  return `${start}-${start + parsed.hosts - 1}`;
}
