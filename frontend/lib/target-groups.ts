import type { Target, VmwareExtra } from "@/lib/api";

export interface TargetGroup {
  key: string;
  name: string;
  address: string;
  target: Target | null;
  vms: Target[];
}

export const isVm = (target: Target) => target.type === "vmware" && target.kind === "vm";
export const vmwareSample = (target: Target) => target.latest?.extra as VmwareExtra | null | undefined;

const scoped = (address: string, value: string) => JSON.stringify([address.toLowerCase(), value.toLowerCase()]);

export function groupTargets(targets: Target[]): TargetGroup[] {
  const groups: TargetGroup[] = [];
  const hostsById = new Map<string, TargetGroup>();
  const hostsByName = new Map<string, Set<TargetGroup>>();
  const vms: Target[] = [];

  function rememberName(group: TargetGroup, name: string) {
    if (!name) return;
    const key = scoped(group.address, name);
    let matches = hostsByName.get(key);
    if (!matches) hostsByName.set(key, matches = new Set());
    matches.add(group);
  }

  for (const target of targets) {
    if (isVm(target)) {
      vms.push(target);
      continue;
    }
    const group = { key: `target:${target.name}`, name: target.name, address: target.address, target, vms: [] };
    groups.push(group);
    if (target.type === "vmware" && target.kind === "host") {
      if (target.moid) hostsById.set(scoped(target.address, target.moid), group);
      rememberName(group, vmwareSample(target)?.hypervisor ?? "");
      rememberName(group, target.name.replace(/^ESXi\s+/i, ""));
    }
  }

  // Resolve managed-object IDs first so older samples can find the same host by name.
  vms.sort((a, b) => Number(Boolean(vmwareSample(b)?.host_moid)) - Number(Boolean(vmwareSample(a)?.host_moid)));
  for (const vm of vms) {
    const reading = vmwareSample(vm);
    const host = reading?.host || vm.hypervisor || vm.address;
    const id = reading?.host_moid ? scoped(vm.address, reading.host_moid) : "";
    const nameKey = scoped(vm.address, host);
    const matches = hostsByName.get(nameKey);
    const nameMatch = matches?.size === 1 ? matches.values().next().value : undefined;
    let group = id ? hostsById.get(id) : nameMatch;
    if (!group) {
      group = {
        key: `inventory:${id || nameKey}`, name: `ESXi ${host}`,
        address: vm.address, target: null, vms: [],
      };
      groups.push(group);
    }
    if (id) hostsById.set(id, group);
    rememberName(group, host);
    group.vms.push(vm);
  }
  return groups;
}
