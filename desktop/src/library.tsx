import { useId, useState } from "react";
import { Button, Glass, Input, Modal } from "glisse";
import { Check, PencilLine, Plus, Trash2 } from "lucide-react";
import { newId } from "./api";
import type { Workspace } from "./api";

type Entry = { id: string; name: string; url?: string };

export function Library({ kind, workspace, locked, saving, onSave }: {
  kind: "profiles" | "proxies"; workspace: Workspace; locked: boolean; saving: boolean;
  onSave: (workspace: Workspace) => Promise<void>;
}) {
  const [editing, setEditing] = useState<Entry | null>(null);
  const [removing, setRemoving] = useState<Entry | null>(null);
  const [error, setError] = useState("");
  const formId = useId();
  const isProfiles = kind === "profiles";
  const label = isProfiles ? "profile" : "proxy";
  const entries = isProfiles
    ? workspace.profiles.map(item => ({ ...item, details: item.rules.length + (item.rules.length === 1 ? " rule" : " rules"), used: 0 }))
    : workspace.proxies.map(item => ({
      ...item, details: item.url,
      used: workspace.profiles.reduce((total, profile) => total + profile.rules.filter(rule => rule.proxy_id === item.id).length, 0),
    }));
  const isNew = editing && !entries.some(entry => entry.id === editing.id);

  function open(entry: Entry) {
    setError("");
    setEditing(entry);
  }

  async function submit(event: React.FormEvent) {
    event.preventDefault();
    if (!editing) return;
    setError("");
    try {
      if (isProfiles) {
        const { id, name } = editing;
        const profiles = isNew
          ? [...workspace.profiles, { id, name, rules: [] }]
          : workspace.profiles.map(profile => profile.id === id ? { ...profile, name } : profile);
        await onSave({ ...workspace, profiles, active_profile: isNew ? id : workspace.active_profile });
      } else {
        const proxy = { id: editing.id, name: editing.name, url: editing.url ?? "" };
        const proxies = isNew
          ? [...workspace.proxies, proxy]
          : workspace.proxies.map(item => item.id === proxy.id ? proxy : item);
        await onSave({ ...workspace, proxies });
      }
      setEditing(null);
    } catch (reason) { setError(String(reason)); }
  }

  async function remove() {
    if (!removing) return;
    setError("");
    try {
      if (isProfiles) {
        const profiles = workspace.profiles.filter(item => item.id !== removing.id);
        const active_profile = workspace.active_profile === removing.id ? profiles[0].id : workspace.active_profile;
        await onSave({ ...workspace, profiles, active_profile });
      } else {
        await onSave({ ...workspace, proxies: workspace.proxies.filter(item => item.id !== removing.id) });
      }
      setRemoving(null);
    } catch (reason) { setError(String(reason)); }
  }

  return <>
    <Glass className="panel settings library">
      <header className="activity-header">
        <p>{isProfiles ? "Switch the active set of rules. Adapter priority and proxies are shared." : "Save a proxy once and select it in any routing rule."}</p>
        <Button variant="filled" icon={<Plus />} disabled={locked} onClick={() => open({ id: newId(), name: "", url: isProfiles ? undefined : "" })}>
          {isProfiles ? "New profile" : "Add proxy"}
        </Button>
      </header>
      {error && !editing && !removing && <p className="error" role="alert">{error}</p>}
      <div className="adapter-list">
        {entries.length === 0 && <p className="form-note">No saved proxies yet.</p>}
        {entries.map(item => {
          const active = isProfiles && workspace.active_profile === item.id;
          const referenced = item.used > 0;
          return <div className="adapter-row library-row" key={item.id}>
            <div><strong>{item.name}</strong><span className="cell-detail">{item.details}</span></div>
            {active && <span className="tag">Active</span>}
            {isProfiles && !active && <Button size="sm" icon={<Check />} disabled={locked} onClick={() => {
              setError("");
              void onSave({ ...workspace, active_profile: item.id }).catch(reason => setError(String(reason)));
            }}>Use profile</Button>}
            {referenced && <span className="tag">{item.used} {item.used === 1 ? "rule" : "rules"}</span>}
            <Button size="sm" icon={<PencilLine />} aria-label={"Edit " + item.name} disabled={locked} onClick={() => open(item)} />
            <Button size="sm" icon={<Trash2 />} aria-label={"Delete " + item.name} disabled={locked || referenced || (isProfiles && entries.length === 1)}
              title={referenced ? "Remove all rule references before deleting this proxy" : "Delete " + label}
              onClick={() => { setError(""); setRemoving(item); }} />
          </div>;
        })}
      </div>
    </Glass>
    {editing && <Modal className="rule-editor"
      title={isNew ? (isProfiles ? "New profile" : "Add proxy") : ("Edit " + label)} open
      onOpenChange={open => { if (!open && !saving) setEditing(null); }}
      footer={<><Button type="button" disabled={saving} onClick={() => setEditing(null)}>Cancel</Button>
        <Button type="submit" form={formId} variant="filled" loading={saving}>Save {label}</Button></>}>
      <form className="rule-form" id={formId} onSubmit={submit}>
        <label htmlFor="library-name">{isProfiles ? "Profile name" : "Proxy name"}</label>
        <Input id="library-name" required value={editing.name} onValueChange={name => setEditing({ ...editing, name })} />
        {!isProfiles && <>
          <label htmlFor="library-url">Proxy URL</label>
          <Input id="library-url" required placeholder="socks5://127.0.0.1:10808" value={editing.url ?? ""}
            onValueChange={url => setEditing({ ...editing, url })} />
          <small>Enter a SOCKS5, HTTP, or HTTPS proxy URL with a host and port.</small>
        </>}
        {error && <p className="error" role="alert">{error}</p>}
      </form>
    </Modal>}
    {removing && <Modal title={"Delete " + removing.name} open
      onOpenChange={open => { if (!open && !saving) setRemoving(null); }}
      footer={<><Button disabled={saving} onClick={() => setRemoving(null)}>Cancel</Button>
        <Button destructive loading={saving} onClick={() => void remove()}>Delete {label}</Button></>}>
      <p className="form-note">{isProfiles ? "This deletes the profile and all its rules." : "This removes the proxy from the shared list."}</p>
      {error && <p className="error" role="alert">{error}</p>}
    </Modal>}
  </>;
}
