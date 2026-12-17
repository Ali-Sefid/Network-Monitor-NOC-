"use client";

import { useEffect, useState, type FormEvent } from "react";
import Icon from "@/components/Icon";

const PROFILE_KEY = "aurora-noc-profile";
const FIELDS = {
  name: { label: "Display name", autoComplete: "nickname", maxLength: 80 },
  role: { label: "Role", autoComplete: "organization-title", maxLength: 80 },
  organization: { label: "Organization", autoComplete: "organization", maxLength: 120 },
} as const;
type Profile = Record<keyof typeof FIELDS, string>;
const fieldNames = Object.keys(FIELDS) as (keyof Profile)[];
const emptyProfile: Profile = { name: "", role: "", organization: "" };

export default function UserProfile() {
  const [saved, setSaved] = useState(emptyProfile);
  const [draft, setDraft] = useState(emptyProfile);
  const [ready, setReady] = useState(false);
  const [message, setMessage] = useState("");
  const [error, setError] = useState("");

  useEffect(() => {
    try {
      const stored: Partial<Profile> | null = JSON.parse(localStorage.getItem(PROFILE_KEY) ?? "null");
      if (stored) {
        const profile = { ...emptyProfile };
        for (const field of fieldNames) {
          const value = stored[field];
          if (typeof value === "string") profile[field] = value.trim().slice(0, FIELDS[field].maxLength);
        }
        setSaved(profile);
        setDraft(profile);
      }
    } catch { /* Start with an empty profile if the saved value cannot be read. */ }
    setReady(true);
  }, []);

  function save(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const profile = { name: draft.name.trim(), role: draft.role.trim(), organization: draft.organization.trim() };
    try {
      localStorage.setItem(PROFILE_KEY, JSON.stringify(profile));
      setSaved(profile);
      setDraft(profile);
      setMessage("Profile saved.");
      setError("");
    } catch {
      setMessage("");
      setError("This browser could not save your profile.");
    }
  }

  const initials = saved.name ? saved.name.split(/\s+/).slice(0, 2).map(word => Array.from(word)[0]).join("").toUpperCase() : "";
  const affiliation = [saved.role, saved.organization].filter(Boolean).join(" · ");

  return <section className="panel user-profile" aria-labelledby="local-profile">
    <header className="user-profile-summary">
      <span className="user-profile-avatar" aria-hidden="true">{initials || <Icon name="user" size={24} />}</span>
      <div>
        <h2 id="local-profile">{saved.name || "Local profile"}</h2>
        {affiliation && <p>{affiliation}</p>}
        <p>Your profile is saved in this browser.</p>
      </div>
    </header>
    <form onSubmit={save}>
      {fieldNames.map(field => <div key={field} className="field">
        <label htmlFor={`profile-${field}`}>{FIELDS[field].label}</label>
        <input id={`profile-${field}`} className="input" value={draft[field]} disabled={!ready}
          autoComplete={FIELDS[field].autoComplete} maxLength={FIELDS[field].maxLength}
          onChange={event => {
            const value = event.target.value;
            setDraft(current => ({ ...current, [field]: value }));
            setMessage("");
            setError("");
          }} />
      </div>)}
      <button type="submit" className="btn" disabled={!ready || fieldNames.every(field => saved[field] === draft[field])}>Save profile</button>
      {message && <p className="hint" role="status">{message}</p>}
      {error && <p className="form-problem" role="alert">{error}</p>}
    </form>
  </section>;
}
