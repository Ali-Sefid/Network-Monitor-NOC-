import { formatIpv4, parseIpv4Address, parseIpv4Block } from "./cidr";

const IPV4_SIZE = 2 ** 32;
export const MAX_SUBNET_PREVIEW = 16;
export const MAX_SUMMARY_INPUTS = 256;
export const MAX_VLSM_REQUESTS = 128;
const MAX_OVERLAP_PREVIEW = 50;

function describeSubnet(start: number, prefix: number) {
  const size = 2 ** (32 - prefix);
  const end = start + size - 1;
  const reserved = prefix < 31;
  return {
    cidr: `${formatIpv4(start)}/${prefix}`,
    size,
    usable: reserved ? size - 2 : size,
    first: formatIpv4(start + Number(reserved)),
    last: formatIpv4(end - Number(reserved)),
    broadcast: reserved ? formatIpv4(end) : null,
    mask: formatIpv4(IPV4_SIZE - size),
    wildcard: formatIpv4(size - 1),
  };
}

export function planSubnet(input: string, splitInput: string) {
  const block = parseIpv4Block(input);
  if (!block) throw new Error("Enter an IPv4 address or CIDR, such as 192.168.10.0/24.");
  const network = describeSubnet(block.start, block.prefix);
  const split = splitInput.trim();
  if (!split) return { network, split: null };
  const prefix = Number(split.replace(/^\//, ""));
  if (!/^\/?\d{1,2}$/.test(split) || prefix <= block.prefix || prefix > 32) {
    throw new Error(block.prefix === 32
      ? "A /32 contains one address and cannot be split."
      : `Enter a split prefix between /${block.prefix + 1} and /32.`);
  }
  const count = 2 ** (prefix - block.prefix);
  const size = 2 ** (32 - prefix);
  const preview = Array.from({ length: Math.min(count, MAX_SUBNET_PREVIEW) }, (_, index) =>
    describeSubnet(block.start + index * size, prefix));
  return { network, split: { prefix, count, preview } };
}

export function planVlsm(parent: string, input: string) {
  const block = parseIpv4Block(parent);
  if (!block) throw new Error("Enter a parent IPv4 network, such as 192.168.10.0/24.");
  const entries = input.split(/\r?\n/).map(entry => entry.trim()).filter(Boolean);
  if (!entries.length) throw new Error("Enter at least one host requirement.");
  if (entries.length > MAX_VLSM_REQUESTS) {
    throw new Error(`Enter up to ${MAX_VLSM_REQUESTS} subnet requests at a time.`);
  }
  const requests = entries.map((entry, index) => {
    const match = /^(?:(.+):\s*)?([1-9]\d*)$/.exec(entry);
    const hosts = match ? Number(match[2]) : 0;
    if (!hosts || hosts > IPV4_SIZE - 2) {
      throw new Error(`Request ${index + 1} needs a positive host count, such as Office: 60.`);
    }
    return { name: match?.[1]?.trim() || `Subnet ${index + 1}`, hosts, size: 2 ** Math.ceil(Math.log2(hosts + 2)) };
  }).sort((a, b) => b.hosts - a.hosts);

  const allocated = requests.reduce((sum, request) => sum + request.size, 0);
  if (allocated > block.size) {
    throw new Error(`The plan needs ${allocated.toLocaleString()} addresses. The parent network has ${block.size.toLocaleString()}.`);
  }

  // Largest blocks first keep every subsequent block aligned on its CIDR boundary.
  let start = block.start;
  const subnets = requests.map(({ name, hosts, size }) => {
    const subnet = describeSubnet(start, 32 - Math.log2(size));
    start += size;
    return { name, hosts, ...subnet };
  });
  return { parent: `${formatIpv4(block.start)}/${block.prefix}`, subnets, allocated, remaining: block.size - allocated };
}

function coverRange(start: number, end: number) {
  const blocks: string[] = [];
  for (let address = start; address <= end;) {
    let size = 2 ** Math.floor(Math.log2(end - address + 1));
    while (address % size !== 0) size /= 2;
    blocks.push(`${formatIpv4(address)}/${32 - Math.log2(size)}`);
    address += size;
  }
  return blocks;
}

export function rangeToCidr(firstInput: string, lastInput: string) {
  const first = parseIpv4Address(firstInput);
  const last = parseIpv4Address(lastInput);
  if (first === null || last === null) throw new Error("Enter a full IPv4 address for both ends of the range.");
  if (first > last) throw new Error("The start address must be before or equal to the end address.");
  return { blocks: coverRange(first, last), total: last - first + 1 };
}

function parseNetworkInputs(input: string) {
  const entries = input.trim().split(/[\s,]+/).filter(Boolean);
  if (!entries.length) throw new Error("Enter at least one IPv4 network or address.");
  if (entries.length > MAX_SUMMARY_INPUTS) {
    throw new Error(`Enter up to ${MAX_SUMMARY_INPUTS} networks or addresses at a time.`);
  }
  return entries.map((entry, index) => {
    const block = parseIpv4Block(entry);
    if (!block) throw new Error(`Entry ${index + 1} is invalid. Use IPv4 addresses or CIDRs.`);
    return {
      start: block.start, end: block.start + block.size - 1,
      cidr: `${formatIpv4(block.start)}/${block.prefix}`, entry: index + 1,
    };
  }).sort((a, b) => a.start - b.start);
}

export function summarizeNetworks(input: string) {
  const ranges = parseNetworkInputs(input);
  const merged: { start: number; end: number }[] = [];
  for (const { start, end } of ranges) {
    const previous = merged.at(-1);
    if (previous && start <= previous.end + 1) previous.end = Math.max(previous.end, end);
    else merged.push({ start, end });
  }

  const exact: string[] = [];
  let total = 0;
  for (const range of merged) {
    total += range.end - range.start + 1;
    exact.push(...coverRange(range.start, range.end));
  }

  const first = merged[0].start;
  const last = merged[merged.length - 1].end;
  const prefix = Math.clz32(first ^ last);
  const size = 2 ** (32 - prefix);
  const covering = `${formatIpv4(Math.floor(first / size) * size)}/${prefix}`;
  return { exact, covering, extra: size - total, total };
}

export function findSubnetOverlaps(input: string) {
  const ranges = parseNetworkInputs(input);
  if (ranges.length < 2) throw new Error("Enter at least two IPv4 networks or addresses to compare.");
  const overlaps: { left: typeof ranges[number]; right: typeof ranges[number]; duplicate: boolean }[] = [];
  let total = 0;

  for (let i = 0; i < ranges.length; i++) {
    const left = ranges[i];
    for (let j = i + 1; j < ranges.length && ranges[j].start <= left.end; j++) {
      const right = ranges[j];
      total++;
      if (overlaps.length < MAX_OVERLAP_PREVIEW) {
        overlaps.push({ left, right, duplicate: left.cidr === right.cidr });
      }
    }
  }
  return { checked: ranges.length, overlaps, total };
}

export function convertWildcard(input: string, source: "subnet" | "wildcard") {
  const value = input.trim();
  let wildcard: number;
  if (source === "subnet" && /^\/?\d{1,2}$/.test(value)) {
    const prefix = Number(value.replace(/^\//, ""));
    if (prefix > 32) throw new Error("Enter a prefix between /0 and /32.");
    wildcard = 2 ** (32 - prefix) - 1;
  } else {
    const mask = parseIpv4Address(value);
    if (mask === null) throw new Error(source === "wildcard"
      ? "Enter a wildcard mask, such as 0.0.0.255."
      : "Enter a prefix or subnet mask, such as /24 or 255.255.255.0.");
    wildcard = source === "wildcard" ? mask : IPV4_SIZE - 1 - mask;
  }
  const hostBits = Math.log2(wildcard + 1);
  const prefix = Number.isInteger(hostBits) ? 32 - hostBits : null;
  if (source === "subnet" && prefix === null) throw new Error("Subnet mask bits must be contiguous.");
  return { wildcard: formatIpv4(wildcard), inverse: formatIpv4(IPV4_SIZE - 1 - wildcard), prefix };
}
