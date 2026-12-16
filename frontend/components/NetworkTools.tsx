"use client";

import { useEffect, useState, type FormEvent, type ReactNode } from "react";
import Icon, { type IconName } from "@/components/Icon";
import {
  convertWildcard, findSubnetOverlaps, MAX_SUMMARY_INPUTS, MAX_VLSM_REQUESTS,
  planSubnet, planVlsm, rangeToCidr, summarizeNetworks,
} from "@/lib/ipv4-planning";

function Calculator<T>({
  id, title, description, icon, action, ready, calculate, children, renderResult,
}: {
  id: string;
  title: string;
  description: string;
  icon: IconName;
  action: string;
  ready: boolean;
  calculate: (data: FormData) => T;
  children: ReactNode;
  renderResult: (result: T) => ReactNode;
}) {
  const [result, setResult] = useState<T | null>(null);
  const [error, setError] = useState("");

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    try {
      setResult(calculate(new FormData(event.currentTarget)));
      setError("");
    } catch (problem) {
      setResult(null);
      setError(problem instanceof Error ? problem.message : "Could not calculate the result.");
    }
  }

  return <section className="panel network-tool" aria-labelledby={id}>
    <header className="panel-head">
      <div className="left">
        <span className="p-ico"><Icon name={icon} size={18} /></span>
        <div><h2 id={id}>{title}</h2><p>{description}</p></div>
      </div>
    </header>
    <form onSubmit={submit} noValidate>
      {children}
      <button type="submit" className="btn" disabled={!ready}>{action}</button>
    </form>
    <div className="network-tool-result" aria-live="polite">
      {error && <p className="form-problem">{error}</p>}
      {result !== null && renderResult(result)}
    </div>
  </section>;
}

function CidrList({ blocks }: { blocks: string[] }) {
  return <ul className="network-tool-blocks">{blocks.map(block => <li key={block}><code>{block}</code></li>)}</ul>;
}

function SubnetCalculator({ ready }: { ready: boolean }) {
  return <Calculator id="subnet-title" title="Subnetting" icon="git-branch"
    description="Inspect an IPv4 subnet or split it into smaller blocks." action="Calculate subnet" ready={ready}
    calculate={data => planSubnet(String(data.get("network")), String(data.get("prefix")))}
    renderResult={({ network, split }) => <>
      <dl className="target-overview-grid">
        <div><dt>Network</dt><dd><code>{network.cidr}</code></dd></div>
        <div><dt>Subnet mask</dt><dd><code>{network.mask}</code></dd></div>
        <div><dt>Wildcard mask</dt><dd><code>{network.wildcard}</code></dd></div>
        <div><dt>Broadcast</dt><dd><code>{network.broadcast ?? "—"}</code></dd></div>
        <div><dt>First usable</dt><dd><code>{network.first}</code></dd></div>
        <div><dt>Last usable</dt><dd><code>{network.last}</code></dd></div>
        <div><dt>Usable addresses</dt><dd>{network.usable.toLocaleString()}</dd></div>
        <div><dt>Total addresses</dt><dd>{network.size.toLocaleString()}</dd></div>
      </dl>
      {split && <section aria-labelledby="subnet-split-title">
        <h3 id="subnet-split-title">{split.count.toLocaleString()} /{split.prefix} subnets</h3>
        {split.count > split.preview.length && <p>Showing the first {split.preview.length} subnets.</p>}
        <ul className="network-tool-blocks">{split.preview.map(block => <li key={block.cidr}>
          <code>{block.cidr}</code>
          <span>{block.usable.toLocaleString()} usable</span>
        </li>)}</ul>
      </section>}
    </>}>
    <div className="form-grid">
      <div className="field">
        <label htmlFor="subnet-network">IPv4 address or CIDR</label>
        <input className="input" id="subnet-network" name="network" placeholder="192.168.10.0/24"
          autoComplete="off" spellCheck={false} required />
      </div>
      <div className="field">
        <label htmlFor="subnet-prefix">Split prefix (optional)</label>
        <input className="input" id="subnet-prefix" name="prefix" placeholder="26"
          autoComplete="off" inputMode="numeric" />
      </div>
    </div>
  </Calculator>;
}

function SupernetCalculator({ ready }: { ready: boolean }) {
  return <Calculator id="supernet-title" title="Supernetting" icon="layers"
    description="Summarize IPv4 networks for routing or documentation." action="Summarize networks" ready={ready}
    calculate={data => summarizeNetworks(String(data.get("networks")))}
    renderResult={result => <>
      <dl className="target-overview-grid">
        <div><dt>Smallest covering network</dt><dd><code>{result.covering}</code></dd></div>
        <div><dt>Input addresses</dt><dd>{result.total.toLocaleString()}</dd></div>
        <div><dt>Extra addresses in covering network</dt><dd>{result.extra.toLocaleString()}</dd></div>
      </dl>
      <h3>Exact CIDR summary</h3>
      <CidrList blocks={result.exact} />
    </>}>
    <div className="field">
      <label htmlFor="supernet-networks">IPv4 networks or addresses</label>
      <textarea className="input" id="supernet-networks" name="networks" rows={3}
        placeholder={"192.168.10.0/24\n192.168.11.0/24"} spellCheck={false}
        aria-describedby="supernet-format" required />
      <p id="supernet-format">Separate up to {MAX_SUMMARY_INPUTS} entries with new lines, spaces, or commas.</p>
    </div>
  </Calculator>;
}

function VlsmPlanner({ ready }: { ready: boolean }) {
  return <Calculator id="vlsm-title" title="VLSM planner" icon="network"
    description="Allocate different-sized subnets from one IPv4 network." action="Plan subnets" ready={ready}
    calculate={data => planVlsm(String(data.get("parent")), String(data.get("hosts")))}
    renderResult={result => <>
      <dl className="target-overview-grid">
        <div><dt>Parent network</dt><dd><code>{result.parent}</code></dd></div>
        <div><dt>Allocated addresses</dt><dd>{result.allocated.toLocaleString()}</dd></div>
        <div><dt>Unallocated addresses</dt><dd>{result.remaining.toLocaleString()}</dd></div>
      </dl>
      <ul className="network-tool-blocks">{result.subnets.map(block => <li key={block.cidr}>
        <strong>{block.name}</strong>
        <code>{block.cidr}</code>
        <small>{block.hosts.toLocaleString()} needed · {block.usable.toLocaleString()} usable</small>
        <small><code>{block.first}</code> to <code>{block.last}</code></small>
      </li>)}</ul>
    </>}>
    <div className="field">
      <label htmlFor="vlsm-parent">Parent IPv4 network</label>
      <input className="input" id="vlsm-parent" name="parent" placeholder="192.168.10.0/24"
        autoComplete="off" spellCheck={false} required />
    </div>
    <div className="field">
      <label htmlFor="vlsm-hosts">Host requirements</label>
      <textarea className="input" id="vlsm-hosts" name="hosts" rows={3}
        placeholder={"Office: 100\nCameras: 25\nGuest: 10"} spellCheck={false}
        aria-describedby="vlsm-format" required />
      <p id="vlsm-format">Enter one host count or name and count per line, up to {MAX_VLSM_REQUESTS}. Each subnet reserves a network and broadcast address.</p>
    </div>
  </Calculator>;
}

function RangeConverter({ ready }: { ready: boolean }) {
  return <Calculator id="range-title" title="IP range to CIDR" icon="arrow-right"
    description="Cover an inclusive IPv4 range with the fewest exact CIDR blocks." action="Convert range" ready={ready}
    calculate={data => rangeToCidr(String(data.get("first")), String(data.get("last")))}
    renderResult={result => <>
      <h3>{result.blocks.length} CIDR {result.blocks.length === 1 ? "block" : "blocks"} · {result.total.toLocaleString()} addresses</h3>
      <CidrList blocks={result.blocks} />
    </>}>
    <div className="form-grid">
      <div className="field">
        <label htmlFor="range-first">Start address</label>
        <input className="input" id="range-first" name="first" placeholder="192.168.10.5"
          autoComplete="off" spellCheck={false} required />
      </div>
      <div className="field">
        <label htmlFor="range-last">End address</label>
        <input className="input" id="range-last" name="last" placeholder="192.168.10.14"
          autoComplete="off" spellCheck={false} required />
      </div>
    </div>
  </Calculator>;
}

function OverlapChecker({ ready }: { ready: boolean }) {
  return <Calculator id="overlap-title" title="Subnet overlap checker" icon="search"
    description="Find duplicate or overlapping IPv4 allocations." action="Check overlaps" ready={ready}
    calculate={data => findSubnetOverlaps(String(data.get("networks")))}
    renderResult={result => <>
      <h3>{result.total.toLocaleString()} overlapping {result.total === 1 ? "pair" : "pairs"}</h3>
      <p>{result.checked.toLocaleString()} entries checked. {result.total > result.overlaps.length
        && `Showing the first ${result.overlaps.length} pairs.`}</p>
      {result.overlaps.length > 0 && <ul className="network-tool-blocks">{result.overlaps.map(({ left, right, duplicate }) =>
        <li key={`${left.entry}-${right.entry}`}>
          <span>#{left.entry} <code>{left.cidr}</code> and #{right.entry} <code>{right.cidr}</code></span>
          <strong>{duplicate ? "Duplicate" : "Overlap"}</strong>
        </li>)}</ul>}
    </>}>
    <div className="field">
      <label htmlFor="overlap-networks">Networks to compare</label>
      <textarea className="input" id="overlap-networks" name="networks" rows={3}
        placeholder={"192.168.10.0/24\n192.168.10.128/25\n192.168.11.0/24"}
        spellCheck={false} aria-describedby="overlap-format" required />
      <p id="overlap-format">Separate up to {MAX_SUMMARY_INPUTS} entries with new lines, spaces, or commas.</p>
    </div>
  </Calculator>;
}

function WildcardConverter({ ready }: { ready: boolean }) {
  const [source, setSource] = useState<"subnet" | "wildcard">("subnet");

  return <Calculator id="wildcard-title" title="Wildcard mask converter" icon="sliders"
    description="Convert between a CIDR prefix, subnet mask, and wildcard mask." action="Convert mask" ready={ready}
    calculate={data => convertWildcard(String(data.get("mask")), data.get("source") === "wildcard" ? "wildcard" : "subnet")}
    renderResult={result => <>
      <dl className="target-overview-grid">
        <div><dt>Wildcard mask</dt><dd><code>{result.wildcard}</code></dd></div>
        <div><dt>{result.prefix === null ? "Inverse bitmask" : "Subnet mask"}</dt><dd><code>{result.inverse}</code></dd></div>
        <div><dt>CIDR prefix</dt><dd><code>{result.prefix === null ? "—" : `/${result.prefix}`}</code></dd></div>
      </dl>
      {result.prefix === null && <p>This wildcard has non-contiguous bits and has no equivalent CIDR prefix.</p>}
    </>}>
    <div className="form-grid">
      <div className="field">
        <label htmlFor="wildcard-source">Convert from</label>
        <div className="select-wrap">
          <select className="select" id="wildcard-source" name="source" value={source}
            onChange={event => setSource(event.target.value === "wildcard" ? "wildcard" : "subnet")}>
            <option value="subnet">CIDR prefix or subnet mask</option>
            <option value="wildcard">Wildcard mask</option>
          </select>
          <span className="chev"><Icon name="chevron-down" size={16} /></span>
        </div>
      </div>
      <div className="field">
        <label htmlFor="wildcard-mask">Mask or prefix</label>
        <input className="input" id="wildcard-mask" name="mask"
          placeholder={source === "wildcard" ? "0.0.0.255" : "/24 or 255.255.255.0"}
          autoComplete="off" spellCheck={false} required />
      </div>
    </div>
  </Calculator>;
}

export default function NetworkTools() {
  const [ready, setReady] = useState(false);
  // Keep the browser from submitting a native form before React takes over.
  useEffect(() => setReady(true), []);

  return <div className="network-tools">
    <SubnetCalculator ready={ready} />
    <SupernetCalculator ready={ready} />
    <VlsmPlanner ready={ready} />
    <RangeConverter ready={ready} />
    <OverlapChecker ready={ready} />
    <WildcardConverter ready={ready} />
  </div>;
}
