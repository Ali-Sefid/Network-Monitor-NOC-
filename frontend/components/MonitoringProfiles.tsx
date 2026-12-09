"use client";
import { useEffect, useState } from "react";
import { assignProfile, getProfiles, saveProfile, type MonitoringProfile, type Profiles, type Target } from "@/lib/api";

const blank = {name:"", failures:3, latency:500, utilization:85, mbps:100, duration:600};
const fields = [
  ["failures","Failed checks before alert"], ["latency","Latency threshold (ms)"],
  ["utilization","Uplink utilization (%)"], ["mbps","Uplink threshold without reported speed (Mbps)"],
  ["duration","Sustained uplink traffic (seconds)"],
] as const;

export default function MonitoringProfiles({targets}: {targets: Target[]}) {
  const [data,setData] = useState<Profiles>({profiles:[], assignments:{}});
  const [draft,setDraft] = useState<MonitoringProfile>(blank);
  const [selected,setSelected] = useState<string[]>([]);
  const [busy,setBusy] = useState(false);
  const [message,setMessage] = useState("");
  useEffect(() => {
    let current = true;
    getProfiles().then(v => {if(current) setData(v);}).catch(() => {if(current) setMessage("Could not load profiles.");});
    return () => {current = false;};
  }, []);
  const saved = data.profiles.find(p => p.name === draft.name);
  const matches = saved && fields.every(([key]) => saved[key] === draft[key]);
  async function submit(action: "save" | "apply" | "detach") {
    setBusy(true);
    try {
      const result = action === "save" ? await saveProfile(draft) : await assignProfile(action === "apply" ? draft.name : null, selected);
      setData(result);
      if(action === "save") setDraft({...draft,name:draft.name.trim()});
      setMessage(action === "save" ? "Profile saved." : "Selected devices updated.");
    } catch(e) {setMessage(e instanceof Error ? e.message : "Could not update profiles.");}
    finally {setBusy(false);}
  }
  return <details className="noc-disclosure"><summary>Device monitoring profiles</summary>
    <fieldset disabled={busy} className="noc-controls">
      <label className="field">Saved profile<select className="select" value={saved?.name ?? ""} onChange={e => setDraft(data.profiles.find(p => p.name === e.target.value) ?? blank)}>
        <option value="">New profile</option>{data.profiles.map(p => <option key={p.name}>{p.name}</option>)}</select></label>
      <label className="field">Profile name<input className="input" maxLength={80} value={draft.name} onChange={e => setDraft({...draft,name:e.target.value})}/></label>
      {fields.map(([key,label]) => <label className="field" key={key}>{label}<input className="input" type="number" value={draft[key]} onChange={e => setDraft({...draft,[key]:Number(e.target.value)})}/></label>)}
      <p className="hint">Saving updates every device using this profile. Uplink rules apply to ports selected in Topology.</p>
      <button className="btn small ghost" disabled={!draft.name.trim()} onClick={() => submit("save")}>Save profile</button>
      {targets.map(t => <label key={t.name}><input type="checkbox" checked={selected.includes(t.name)} onChange={e => setSelected(e.target.checked ? [...selected,t.name] : selected.filter(n => n !== t.name))}/> {t.name} · {data.assignments[t.name] ?? "Global defaults"}</label>)}
      <button className="btn small primary" disabled={!matches || !selected.length} onClick={() => submit("apply")}>Apply profile to selected devices</button>
      <button className="btn small ghost" disabled={!selected.length} onClick={() => submit("detach")}>Use global defaults</button>
    </fieldset><p role="status">{message}</p></details>;
}
