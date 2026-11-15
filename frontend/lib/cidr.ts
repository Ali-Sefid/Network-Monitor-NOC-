// The CIDR rules the discovery backend enforces, mirrored so the UI can preview
// a range before saving or sweeping it. Keep in sync with app/discovery.py.

export const MAX_HOSTS = 1024;

export interface CidrInfo {
  network: string;
  hosts: number;
  private: boolean;
}

const CIDR_RE = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?:\/(\d{1,2}))?$/;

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

const BLOCKS = PRIVATE_BLOCKS.map(([ip, bits]) => ({
  base: toInt(ip),
  mask: bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0,
  bits,
}));

export function parseCidr(raw: string): CidrInfo | null {
  const m = raw.trim().match(CIDR_RE);
  if (!m) return null;
  const octets = m.slice(1, 5).map(Number);
  const bits = m[5] === undefined ? 32 : Number(m[5]);
  if (octets.some((o) => o > 255) || bits > 32) return null;
  const size = 2 ** (32 - bits);
  if (size > MAX_HOSTS) return null;
  const base = Math.floor(octets.reduce((n, o) => n * 256 + o, 0) / size) * size;
  const network = `${(base >>> 24) & 255}.${(base >>> 16) & 255}.${(base >>> 8) & 255}.${base & 255}/${bits}`;
  return {
    network,
    hosts: bits >= 31 ? size : size - 2,
    private: BLOCKS.some((b) => b.bits <= bits && ((base & b.mask) >>> 0) === b.base),
  };
}

export function cidrProblem(raw: string): string | null {
  const v = raw.trim();
  if (!v) return "Enter a CIDR range, e.g. 192.168.200.0/24";
  if (!CIDR_RE.test(v)) return "Use IPv4 CIDR notation — address/prefix, e.g. 192.168.200.0/24";
  if (parseCidr(v)) return null;
  const [ip, prefix] = v.split("/");
  if (ip.split(".").some((o) => Number(o) > 255)) return "Each octet must be 0–255";
  if (Number(prefix) > 32) return "The prefix must be /0 – /32";
  return `Range too large — discovery caps at ${MAX_HOSTS} addresses, so use /22 or smaller`;
}

// Malformed input reads as private so the opt-in stays hidden and the backend
// delivers the real validation error.
export const isPrivateCidr = (raw: string) => parseCidr(raw)?.private ?? true;

export const addresses = (n: number) => `${n} ${n === 1 ? "address" : "addresses"}`;