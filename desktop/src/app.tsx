import { useEffect, useId, useRef, useState } from "react";
import {
  Button, Glass, Input, Modal, SegmentedControl, Sidebar, SidebarContent,
  SidebarGroup, SidebarHeader, SidebarInset, SidebarMenu, SidebarMenuButton,
  SidebarMenuItem, SidebarProvider, Switch,
} from "glisse";
import {
  Activity, ArrowDown, ArrowUp, Download, EthernetPort, FolderOpen, Layers3,
  PencilLine, Play, Plus, RefreshCw, Server, Settings2, Square, Trash2, Stethoscope,
} from "lucide-react";
import * as api from "./api";
import type { Adapter, AdapterSelection, Profile, Rule, Runtime, SavedProxy, Workspace } from "./api";
import { Library } from "./library";

const pages = [
  { value: "rules", label: "Rules", icon: Layers3 },
  { value: "profiles", label: "Profiles", icon: FolderOpen },
  { value: "proxies", label: "Proxies", icon: Server },
  { value: "activity", label: "Activity", icon: Activity },
  { value: "diagnostics", label: "Diagnostics", icon: Stethoscope },
  { value: "settings", label: "Settings", icon: Settings2 },
] as const;
type Page = (typeof pages)[number]["value"];

const filters = [
  { value: "all", label: "All" }, { value: "tcp", label: "TCP" },
  { value: "udp", label: "UDP" },
];

function move<T>(items: T[], from: number, to: number) {
  const result = [...items];
  const [item] = result.splice(from, 1);
  result.splice(to, 0, item);
  return result;
}

export function App() {
  const [page, setPage] = useState<Page>("rules");
  const [data, setData] = useState<api.Dashboard | null>(api.desktop ? null : api.preview);
  const [transition, setTransition] = useState(false);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState("");
  const [editing, setEditing] = useState<number | "new" | null>(null);
  const [deleting, setDeleting] = useState<number | null>(null);
  const [importing, setImporting] = useState(false);
  const [updateVersion, setUpdateVersion] = useState("");
  const [updateError, setUpdateError] = useState("");
  const [installing, setInstalling] = useState(false);
  const checkedAtStartup = useRef(false);

  useEffect(() => {
    if (!api.desktop) return;
    let active = true;
    void api.dashboard().then(result => { if (active) setData(result); })
      .catch(reason => { if (active) setError(String(reason)); });
    const timer = window.setInterval(() => {
      if (document.hidden) return;
      void api.snapshot().then(runtime => {
        if (active) setData(previous => previous && { ...previous, runtime });
      }).catch(() => undefined);
    }, 750);
    return () => { active = false; window.clearInterval(timer); };
  }, []);

  const runtime = data?.runtime ?? api.stopped;
  const running = runtime.state === "running";
  const busy = transition || runtime.state === "starting" || runtime.state === "stopping";
  const locked = !data || busy || saving;
  const workspace = data?.workspace;
  const checkAtStartup = workspace?.check_updates_on_startup;
  useEffect(() => {
    if (!api.desktop || checkAtStartup === undefined || checkedAtStartup.current) return;
    checkedAtStartup.current = true;
    if (!checkAtStartup) return;
    let active = true;
    const timer = window.setTimeout(() => {
      void api.checkStartupUpdate().then(update => {
        if (active && update) setUpdateVersion(update.version);
      }).catch(() => undefined);
    }, 750);
    return () => { active = false; window.clearTimeout(timer); };
  }, [checkAtStartup]);
  const activeProfile = workspace?.profiles.find(item => item.id === workspace.active_profile);
  const profile = workspace && activeProfile ? {
    rules: activeProfile.rules,
    adapter_order: workspace.adapter_order,
    default_to_primary: workspace.default_to_primary,
    minimize_to_tray: workspace.minimize_to_tray,
  } : null;
  const canStart = !!profile && (profile.adapter_order.length > 0 || profile.rules.some(rule => rule.enabled));

  async function toggleEngine() {
    setTransition(true);
    setError("");
    try {
      await (running ? api.stop() : api.start());
      const actual = await api.snapshot();
      setData(previous => previous && { ...previous, runtime: actual });
    } catch (reason) {
      setError(String(reason));
    } finally {
      setTransition(false);
    }
  }

  async function saveWorkspace(next: Workspace) {
    setSaving(true);
    setError("");
    try {
      const saved = api.desktop ? await api.save(next) : next;
      setData(previous => previous && { ...previous, workspace: saved });
    } finally {
      setSaving(false);
    }
  }

  async function saveProfile(next: Profile) {
    if (!workspace) return;
    const { rules, ...preferences } = next;
    await saveWorkspace({
      ...workspace, ...preferences,
      profiles: workspace.profiles.map(item => item.id === workspace.active_profile ? { ...item, rules } : item),
    });
  }

  async function installUpdate() {
    setInstalling(true);
    setUpdateError("");
    try { await api.installUpdate(updateVersion); }
    catch (reason) { setUpdateError(String(reason)); }
    finally { setInstalling(false); }
  }

  async function dismissUpdate() {
    if (!workspace) return;
    setUpdateError("");
    try {
      await saveWorkspace({ ...workspace, dismissed_update: updateVersion });
      setUpdateVersion("");
    } catch (reason) { setUpdateError(String(reason)); }
  }

  function updateProfile(next: Profile) {
    void saveProfile(next).catch(reason => setError(String(reason)));
  }

  async function importProfile(source: api.ImportSource, selected: string) {
    if (!workspace) throw new Error("The routing profiles are still loading.");
    setSaving(true);
    setError("");
    try {
      const result = await api.importProfile(source, selected, workspace.revision);
      setData(previous => previous && { ...previous, workspace: result.workspace });
      return result.report;
    } finally {
      setSaving(false);
    }
  }

  async function refreshAdapters() {
    try {
      if (!api.desktop) return;
      const adapters = await api.adapters();
      setData(previous => previous && { ...previous, adapters });
    } catch (reason) {
      setError(String(reason));
    }
  }

  return <>
    <div className="backdrop" data-glisse-backdrop="" />
    <SidebarProvider className="shell">
      <Sidebar collapsible="none" className="sidebar">
        <SidebarHeader><div className="brand"><img src="/lanepivot.png" alt="" width={32} height={32} /> LanePivot</div></SidebarHeader>
        <SidebarContent>
          <SidebarGroup>
            <SidebarMenu>
              {pages.map(({ value, label, icon: Icon }) => (
                <SidebarMenuItem key={value}>
                  <SidebarMenuButton isActive={page === value} onClick={() => {
                    setPage(value);
                    if (value === "settings" || value === "diagnostics") void refreshAdapters();
                  }}>
                    <Icon aria-hidden="true" /> {label}
                  </SidebarMenuButton>
                </SidebarMenuItem>
              ))}
            </SidebarMenu>
          </SidebarGroup>
        </SidebarContent>
      </Sidebar>
      <SidebarInset className="workspace">
        <header className="heading">
          <div className="heading-title">
            <h1>{page === "rules" ? "Routing rules" : pages.find(item => item.value === page)?.label}</h1>
            <span className={"status" + (running ? " running" : "")} role="status">
              <span className="status-dot" aria-hidden="true" />
              {api.desktop ? runtime.state : "Preview"}
            </span>
          </div>
          <div className="actions">
            <Button icon={running ? <Square /> : <Play />} size="lg" loading={busy}
              disabled={!api.desktop || !data || (!running && (!canStart || saving))}
              onClick={() => void toggleEngine()}>{running ? "Stop" : "Start"}</Button>
            {page === "rules" && <>
              {api.desktop && <Button icon={<Download />} size="lg" disabled={locked}
                onClick={() => setImporting(true)}>Import rules</Button>}
              <Button icon={<Plus />} variant="filled" size="lg" disabled={locked}
                onClick={() => { void refreshAdapters(); setEditing("new"); }}>Add rule</Button>
            </>}
          </div>
        </header>
        {(error || runtime.error) && <div role="alert" className="error">{error || runtime.error}</div>}
        {running && (runtime.unavailable > 0 || runtime.unreachable > 0 || runtime.limited_tcp) &&
          <div className="error" role="status">
            {runtime.unavailable > 0 && <div>{runtime.unavailable} unavailable route(s). Matching traffic is blocked until recovery.</div>}
            {runtime.unreachable > 0 && <div>Proxy connection failed. Check your proxy in Diagnostics.</div>}
            {runtime.limited_tcp && <div>One TCP address family is unavailable. See Activity for details.</div>}
          </div>}
        {data && workspace && profile && page === "diagnostics" &&
          <Diagnostics runtime={runtime} adapters={data.adapters} profile={profile} proxies={workspace.proxies} onRefresh={() => void refreshAdapters()} />}
        {!data && !error && <p role="status">Loading LanePivot…</p>}
        {profile && workspace && page === "rules" && <>
          <label className="active-profile-picker">Profile
            <select value={workspace.active_profile} disabled={locked} onChange={event => {
              const active_profile = event.target.value;
              void saveWorkspace({ ...workspace, active_profile }).catch(reason => setError(String(reason)));
            }}>
              {workspace.profiles.map(item => <option value={item.id} key={item.id}>{item.name}</option>)}
            </select>
          </label>
          <RuleTable profile={profile} proxies={workspace.proxies} locked={locked} onEdit={index => {
            void refreshAdapters();
            setEditing(index);
          }} onDelete={setDeleting} onChange={updateProfile} />
          <ActivityPanel runtime={runtime} />
        </>}
        {workspace && (page === "profiles" || page === "proxies") && <Library key={page} kind={page}
          workspace={workspace} locked={locked} saving={saving} onSave={saveWorkspace} />}
        {data && page === "activity" && <ActivityPanel runtime={runtime} expanded
          onOpenDiagnostics={api.desktop ? () => void api.openDiagnosticLog().catch(reason => setError(String(reason))) : undefined} />}
        {data && profile && workspace && page === "settings" && <Settings profile={profile} adapters={data.adapters}
          locked={locked} onChange={updateProfile} onRefresh={() => void refreshAdapters()}
          startupUpdates={workspace.check_updates_on_startup} onStartupUpdates={check_updates_on_startup => {
            void saveWorkspace({ ...workspace, check_updates_on_startup }).catch(reason => setError(String(reason)));
          }} />}
      </SidebarInset>
    </SidebarProvider>
    {updateVersion && workspace?.check_updates_on_startup && <Modal title={"LanePivot " + updateVersion + " is available"} open
      dismissible={!installing && !saving} onOpenChange={open => { if (!open && !installing && !saving) setUpdateVersion(""); }}
      footer={<>
        <Button disabled={installing || saving} onClick={() => void dismissUpdate()}>Don't show again</Button>
        <Button disabled={installing || saving} onClick={() => setUpdateVersion("")}>Remind Later</Button>
        <Button icon={<Download />} variant="filled" disabled={saving} loading={installing} onClick={() => void installUpdate()}>Update now</Button>
      </>}>
      <p className="form-note">Download the new installer from GitHub Releases. LanePivot will stop routing after the download is verified and before the installer opens.</p>
      <p className="form-note">“Don't show again” hides this version’s reminder. You can turn off startup checks in Settings.</p>
      {updateError && <p className="error" role="alert">{updateError}</p>}
    </Modal>}
    {importing && <ImportRules saving={saving} onImport={importProfile} onClose={() => setImporting(false)} />}
    {editing !== null && profile && data && workspace && <RuleEditor
      rule={editing === "new" ? api.newRule() : profile.rules[editing]}
      adapterOrder={profile.adapter_order} adapters={data.adapters} proxies={workspace.proxies} saving={saving}
      onSave={async rule => {
        const rules = [...profile.rules];
        if (editing === "new") rules.push(rule);
        else rules[editing] = rule;
        await saveProfile({ ...profile, rules });
        setEditing(null);
      }} onClose={() => setEditing(null)} />}
    {deleting !== null && profile && <Modal title={"Delete " + profile.rules[deleting].name} open
      onOpenChange={open => { if (!open && !saving) setDeleting(null); }}>
      <p className="form-note">The rule will be removed from this profile.</p>
      {error && <p className="error" role="alert">{error}</p>}
      <div className="form-actions"><Button disabled={saving} onClick={() => setDeleting(null)}>Cancel</Button>
        <Button destructive loading={saving} onClick={() => void saveProfile({
          ...profile, rules: profile.rules.filter((_, index) => index !== deleting),
        }).then(() => setDeleting(null)).catch(reason => setError(String(reason)))}>Delete rule</Button></div>
    </Modal>}
  </>;
}

function ImportRules({ saving, onImport, onClose }: {
  saving: boolean; onImport: (source: api.ImportSource, selected: string) => Promise<api.ImportReport>; onClose: () => void;
}) {
  const formId = useId();
  const [source, setSource] = useState<api.ImportSource>("proxifier");
  const [profiles, setProfiles] = useState<api.SourceProfile[]>([]);
  const [selected, setSelected] = useState("");
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [report, setReport] = useState<api.ImportReport | null>(null);

  useEffect(() => {
    let active = true;
    void api.sourceProfiles(source).then(choices => {
      if (!active) return;
      setProfiles(choices);
      setSelected(choices.find(profile => profile.selected)?.id ?? choices[0]?.id ?? "");
    }).catch(reason => {
      if (active) setError(String(reason));
    }).finally(() => {
      if (active) setLoading(false);
    });
    return () => { active = false; };
  }, [source]);

  async function submit(event: React.FormEvent) {
    event.preventDefault();
    if (!selected || saving) return;
    setError("");
    try { setReport(await onImport(source, selected)); }
    catch (reason) { setError(String(reason)); }
  }

  return <Modal className="rule-editor" title="Import rules" open
    onOpenChange={open => { if (!open && !saving) onClose(); }}
    footer={report ? <Button variant="filled" onClick={onClose}>Done</Button> : <>
      <Button disabled={saving} onClick={onClose}>Cancel</Button>
      <Button type="submit" form={formId} variant="filled" icon={<Download />} disabled={!selected || loading}
        loading={saving}>Import rules</Button>
    </>}>
    {report ? <div className="import-summary">
      <p role="status">{report.added} added · {report.duplicates} already present · {report.skipped.length} skipped</p>
      {report.skipped.length > 0 && <ul>{report.skipped.map((reason, index) => <li key={index}>{reason}</li>)}</ul>}
    </div> : <form id={formId} className="rule-form" onSubmit={submit}>
      <label htmlFor="import-source">Import from</label>
      <select id="import-source" value={source} disabled={saving} onChange={event => {
        setSource(event.target.value as api.ImportSource);
        setLoading(true);
        setProfiles([]);
        setSelected("");
        setError("");
      }}>
        <option value="proxifier">Proxifier</option>
        <option value="proxybridge">ProxyBridge</option>
      </select>
      <label htmlFor="import-profile">Saved profile</label>
      <select id="import-profile" value={selected} disabled={loading || saving || !profiles.length}
        onChange={event => setSelected(event.target.value)}>
        {!profiles.length && <option value="">{loading ? "Looking for profiles…" : "No saved profiles found"}</option>}
        {profiles.map(profile => <option value={profile.id} key={profile.id}>{profile.name}</option>)}
      </select>
      <small>Imported rules are added below your existing rules and saved automatically.</small>
      {error && <p className="error" role="alert">{error}</p>}
    </form>}
  </Modal>;
}

function adapterLabel(adapter: AdapterSelection, primary?: string) {
  if (adapter.kind === "named") return adapter.name;
  if (adapter.kind === "primary") return primary ? primary + " (primary)" : "Primary adapter";
  return "Windows default";
}

function RuleTable({ profile, proxies, locked, onEdit, onDelete, onChange }: {
  profile: Profile; proxies: SavedProxy[]; locked: boolean; onEdit: (index: number) => void; onDelete: (index: number) => void;
  onChange: (profile: Profile) => void;
}) {
  const { rules } = profile;
  const update = (next: Rule[]) => onChange({ ...profile, rules: next });
  return <Glass className="panel table-panel">
    <div className="table-caption">
      <p>First enabled match wins. Changes apply while routing is running.</p>
      <span>{rules.length} {rules.length === 1 ? "rule" : "rules"}</span>
    </div>
    {rules.length === 0 ? <p className="empty-rules">Add a rule to route an application through a proxy, bind it to an adapter, or block it.</p> :
      <div className="table-scroll" tabIndex={0} role="region" aria-label="Application routing rules">
        <table>
          <thead><tr>{["Rule", "Destination", "Action", "On", "Priority", "Manage"].map(column =>
            <th key={column} scope="col">{column}</th>)}</tr></thead>
          <tbody>{rules.map((rule, index) => <tr key={rule.id} className={rule.enabled ? "" : "disabled-rule"}>
            <th scope="row"><span className="break-text">{rule.name}</span>
              <code className="cell-detail clipped" title={rule.applications}>{rule.applications || "Any application"}</code></th>
            <td><span className="clipped" title={rule.hosts}>{rule.hosts === "*" || !rule.hosts ? "Any host" : rule.hosts}</span>
              <code className="cell-detail clipped" title={rule.ports}>{rule.ports === "*" || !rule.ports ? "Any port" : rule.ports}</code></td>
            <td><span className={"route-pill " + rule.action}>{rule.action}</span>
              {rule.action !== "block" && <span className="cell-detail clipped" title={rule.proxy || undefined}>
                {rule.action === "proxy" ? proxies.find(proxy => proxy.id === rule.proxy_id)?.name ?? rule.proxy : adapterLabel(rule.adapter, profile.adapter_order[0])}
              </span>}
              {rule.action === "proxy" && <span className="cell-detail">
                {adapterLabel(rule.adapter, profile.adapter_order[0])}
              </span>}
              <span className="cell-detail">{rule.protocol === "both" ? "TCP + UDP" : rule.protocol.toUpperCase()}</span>
            </td>
            <td><Switch aria-label={"Enable " + rule.name} checked={rule.enabled} disabled={locked}
              onCheckedChange={enabled => update(rules.map((item, at) => at === index ? { ...item, enabled } : item))} /></td>
            <td><div className="row-actions">
              <Button size="sm" icon={<ArrowUp />} aria-label={"Move " + rule.name + " up"} disabled={locked || index === 0}
                onClick={() => update(move(rules, index, index - 1))} />
              <Button size="sm" icon={<ArrowDown />} aria-label={"Move " + rule.name + " down"} disabled={locked || index === rules.length - 1}
                onClick={() => update(move(rules, index, index + 1))} />
            </div></td>
            <td><div className="row-actions">
              <Button size="sm" icon={<PencilLine />} aria-label={"Edit " + rule.name} disabled={locked} onClick={() => onEdit(index)} />
              <Button size="sm" icon={<Trash2 />} aria-label={"Delete " + rule.name} disabled={locked} onClick={() => onDelete(index)} />
            </div></td>
          </tr>)}</tbody>
        </table>
      </div>}
  </Glass>;
}

function Diagnostics({ runtime, adapters, profile, proxies, onRefresh }: {
  runtime: Runtime; adapters: Adapter[]; profile: Profile; proxies: SavedProxy[]; onRefresh: () => void;
}) {
  const [selected, setSelected] = useState(proxies[0]?.id ?? "");
  const [busy, setBusy] = useState("");
  const [result, setResult] = useState<Record<string, string>>({});
  const targetNames = new Set([...profile.adapter_order, ...profile.rules.flatMap(r =>
    r.enabled && r.action !== "block" && r.adapter.kind === "named" ? [r.adapter.name] : [])]);
  const missing = [...targetNames].filter(name => !adapters.some(a => a.name.toLowerCase() === name.toLowerCase()));
  async function check(key: string, action: () => Promise<string>) {
    setBusy(key);
    setResult(prev => ({ ...prev, [key]: "Checking…" }));
    try {
      const text = await action();
      setResult(prev => ({ ...prev, [key]: text }));
    } catch (reason) {
      setResult(prev => ({ ...prev, [key]: String(reason) }));
    } finally { setBusy(""); }
  }
  const disabled = !!busy || !api.desktop;
  return <div className="settings-stack diagnostics">
    <Glass className="panel settings">
      <header className="activity-header">
        <h2>Installation</h2>
        <Button icon={<RefreshCw />} loading={busy === "files"} disabled={disabled}
          onClick={() => void check("files", api.checkInstallation)}>Verify files</Button>
      </header>
      <p role="status">{result.files || "Check WebView2, the routing engine and both WinDivert files without loading the driver."}</p>
    </Glass>
    <Glass className="panel settings">
      <header className="activity-header">
        <h2>Network adapters</h2>
        <Button icon={<RefreshCw />} disabled={disabled} onClick={onRefresh}>Refresh</Button>
      </header>
      <p role="status">{adapters.length} active · {missing.length ? "Unavailable — " + missing.join(", ") : "All selected adapters available"}</p>
      <div className="adapter-list">{adapters.map(a => <div className="adapter-row" key={a.name}>
        <EthernetPort aria-hidden="true" /><div>{a.name}</div>
        <span>{[a.ipv4.length && "IPv4", a.ipv6.length && "IPv6"].filter(Boolean).join(" · ") || "No IP address"}</span>
      </div>)}</div>
    </Glass>
    <Glass className="panel settings">
      <h2>Proxy connectivity</h2>
      {proxies.length ? <>
        <div className="activity-header">
          <label className="active-profile-picker">Proxy
            <select value={selected} disabled={disabled} onChange={event => {
              setSelected(event.target.value);
              setResult(prev => ({ ...prev, proxy: "" }));
            }}>{proxies.map(p => <option value={p.id} key={p.id}>{p.name}</option>)}</select>
          </label>
          <Button icon={<Play />} variant="filled" disabled={disabled} loading={busy === "proxy"}
            onClick={() => void check("proxy", () => api.testProxy(selected))}>Run test</Button>
        </div>
        <p>Uses the Windows default route to reach the saved proxy. Tests TCP CONNECT to 1.1.1.1 on port 443. SOCKS5 also sends an example.com DNS query to 1.1.1.1 on UDP port 53.</p>
        {result.proxy && <output role="status">{result.proxy}</output>}
      </> : <p>Add a saved proxy in Proxies to run a connection test.</p>}
    </Glass>
    <Glass className="panel settings">
      <h2>Session report</h2>
      <p>UDP drops · {runtime.udp_drops[0]} capacity · {runtime.udp_drops[1]} queue full · {runtime.udp_drops[2]} unavailable</p>
      <p>The report excludes names, addresses, rules and traffic logs.</p>
      <div className="actions">
        <Button icon={<FolderOpen />} disabled={disabled} onClick={() => void check("export", async () => {
          await api.openDiagnosticLog(); return "Local log opened.";
        })}>Open local log</Button>
        <Button icon={<Download />} disabled={disabled} onClick={() => void check("export", api.exportDiagnostics)}>Export report</Button>
      </div>
      {result.export && <output role="status">{result.export}</output>}
    </Glass>
  </div>;
}

function Settings({ profile, adapters, locked, onChange, onRefresh, startupUpdates, onStartupUpdates }: {
  profile: Profile; adapters: Adapter[]; locked: boolean; onChange: (profile: Profile) => void; onRefresh: () => void;
  startupUpdates: boolean; onStartupUpdates: (enabled: boolean) => void;
}) {
  const order = profile.adapter_order;
  const available = adapters.filter(adapter => !order.includes(adapter.name));
  const setOrder = (adapter_order: string[]) => onChange({ ...profile, adapter_order });
  const primaryRequired = profile.default_to_primary || profile.rules.some(rule => rule.action !== "block" && rule.adapter.kind === "primary");

  function adapterInfo(name: string) {
    const found = adapters.find(adapter => adapter.name === name);
    return found ? [...found.ipv4, ...found.ipv6].join(", ") : "Unavailable";
  }

  return <div className="settings-stack">
    <Glass className="panel settings">
      <header className="activity-header">
        <div><h2>Adapter priority</h2><p className="form-note">Start applies Windows metrics when two or more adapters are ranked. Stop or Quit returns managed adapters to Automatic.</p></div>
        <Button icon={<RefreshCw />} onClick={onRefresh}>Refresh adapters</Button>
      </header>
      <div className="adapter-list">
        {order.length === 0 && <p className="form-note">Add an adapter to set your primary connection.</p>}
        {order.map((name, index) => <div className="adapter-row" key={name}>
          <EthernetPort aria-hidden="true" />
          <div><strong>{name}</strong><code className="cell-detail">{adapterInfo(name)}</code></div>
          <span className="tag">{index === 0 ? "Primary" : index === 1 ? "Secondary" : "Priority " + (index + 1)}
            {order.length >= 2 && " · Metric " + (index === 0 ? 1 : 10000 - order.length + index)}</span>
          <div className="row-actions">
            <Button size="sm" icon={<ArrowUp />} aria-label={"Move " + name + " up"} disabled={locked || index === 0}
              onClick={() => setOrder(move(order, index, index - 1))} />
            <Button size="sm" icon={<ArrowDown />} aria-label={"Move " + name + " down"} disabled={locked || index === order.length - 1}
              onClick={() => setOrder(move(order, index, index + 1))} />
            <Button size="sm" icon={<Trash2 />} aria-label={"Remove " + name + " from priority"} disabled={locked || (order.length === 1 && primaryRequired)}
              onClick={() => setOrder(order.filter(adapter => adapter !== name))} />
          </div>
        </div>)}
        {available.map(({ name }) => <div className="adapter-row" key={name}>
          <EthernetPort aria-hidden="true" />
          <div><strong>{name}</strong><code className="cell-detail">{adapterInfo(name)}</code></div>
          <Button size="sm" icon={<Plus />} disabled={locked} onClick={() => setOrder([...order, name])}>Add to priority</Button>
        </div>)}
      </div>
      <label className="setting-toggle">
        <span><strong>Send unmatched connections through primary</strong>
        <small>When off, unmatched traffic follows Windows routing.</small></span>
        <Switch checked={profile.default_to_primary} disabled={locked || !order.length}
          onCheckedChange={default_to_primary => onChange({ ...profile, default_to_primary })} />
      </label>
    </Glass>
    <Glass className="panel settings">
      <h2>System tray</h2>
      <p>Close hides LanePivot to the tray and keeps routing active. Minimize sends it to the taskbar. Select Quit from the tray to stop routing and exit.</p>
    </Glass>
    <Glass className="panel settings">
      <h2>Updates</h2>
      <label className="setting-toggle">
        <span><strong>Check for updates on startup</strong>
          <small>Check GitHub Releases once when LanePivot opens.</small></span>
        <Switch checked={startupUpdates} disabled={locked} onCheckedChange={onStartupUpdates} />
      </label>
    </Glass>
  </div>;
}

function ActivityPanel({ runtime, expanded, onOpenDiagnostics }: {
  runtime: Runtime; expanded?: boolean; onOpenDiagnostics?: () => void;
}) {
  const [filter, setFilter] = useState("all");
  const logs = runtime.logs.filter(({ line }) => filter === "all" || line.toLowerCase().startsWith(filter + " "));
  const shown = logs.slice(expanded ? -300 : -8);
  return <Glass className="panel activity">
    <header className="activity-header">
      <h2>{expanded ? "Connection log" : "Live activity"}</h2>
      <div className="actions">
        {onOpenDiagnostics && <Button icon={<FolderOpen />} onClick={onOpenDiagnostics}>Open diagnostic log</Button>}
        <SegmentedControl aria-label="Protocol filter" items={filters} value={filter} onValueChange={setFilter} />
      </div>
    </header>
    <div className={"log" + (expanded ? " expanded" : "")} aria-label="Recent connections">
      {shown.length ? shown.map(({ id, line }) => <div key={id}><code>{line}</code></div>)
        : <p>{runtime.state === "running" ? "Waiting for matching traffic." : "Start routing to see traffic."}</p>}
    </div>
  </Glass>;
}

function RuleEditor({ rule, adapterOrder, adapters, proxies, saving, onSave, onClose }: {
  rule: Rule; adapterOrder: string[]; adapters: Adapter[]; proxies: SavedProxy[]; saving: boolean;
  onSave: (rule: Rule) => Promise<void>; onClose: () => void;
}) {
  const formId = useId();
  const [draft, setDraft] = useState(rule);
  const [error, setError] = useState("");
  const [browsing, setBrowsing] = useState(false);
  const named = draft.adapter.kind === "named" ? draft.adapter.name : "";
  const choices = [...new Set([...adapterOrder, ...adapters.map(adapter => adapter.name), ...(named ? [named] : [])])];
  const adapterValue = draft.adapter.kind === "named" ? "named:" + draft.adapter.name : draft.adapter.kind;

  function set<K extends keyof Rule>(key: K, value: Rule[K]) {
    setDraft(previous => ({ ...previous, [key]: value }));
  }

  async function browse() {
    setError("");
    setBrowsing(true);
    try {
      const file = await api.pickExecutable();
      if (file) setDraft(previous => {
        const list = previous.applications.trim();
        const value = /[;,]/.test(file) ? '"' + file + '"' : file;
        return { ...previous, applications: list && list !== "*" ? list + "; " + value : value };
      });
    } catch (reason) {
      setError(String(reason));
    } finally {
      setBrowsing(false);
    }
  }

  async function submit(event: React.FormEvent) {
    event.preventDefault();
    setError("");
    try {
      await onSave({ ...draft, name: draft.name.trim(), proxy: draft.proxy.trim() });
    } catch (reason) {
      setError(String(reason));
    }
  }

  return <Modal className="rule-editor" title={rule.name ? "Edit rule" : "Add rule"} open
    footer={<>
      <Button type="button" disabled={saving || browsing} onClick={onClose}>Cancel</Button>
      <Button type="submit" form={formId} variant="filled" icon={<Plus />} loading={saving} disabled={browsing}>Save rule</Button>
    </>}
    onOpenChange={open => { if (!open && !saving && !browsing) onClose(); }}>
    <form id={formId} className="rule-form" onSubmit={submit}>
      <label htmlFor="rule-name">Rule name</label>
      <Input id="rule-name" required value={draft.name} onValueChange={value => set("name", value)} />
      <div className="field-heading">
        <label htmlFor="applications">Applications</label>
        {api.desktop && <Button type="button" size="sm" icon={<FolderOpen />} loading={browsing} disabled={saving}
          onClick={() => void browse()}>Browse .exe</Button>}
      </div>
      <textarea id="applications" value={draft.applications} rows={2} placeholder="app.exe; launcher.exe"
        onChange={event => set("applications", event.target.value)} />
      <small>Use filenames, full paths, or wildcard masks. Leave blank for any application.</small>
      <div className="form-columns">
        <div>
          <label htmlFor="hosts">Target hosts</label>
          <Input id="hosts" placeholder="*.example.com; 203.0.113.0/24" value={draft.hosts}
            onValueChange={value => set("hosts", value)} />
          <small>Leave blank for any host. Wildcards use the Windows DNS cache.</small>
        </div>
        <div>
          <label htmlFor="ports">Target ports</label>
          <Input id="ports" placeholder="* or 443; 5000-5100" value={draft.ports}
            onValueChange={value => set("ports", value)} />
          <small>Leave blank or use * for any port.</small>
        </div>
      </div>
      <div className="form-columns">
        <div>
          <label htmlFor="action">Action</label>
          <select id="action" value={draft.action} onChange={event => set("action", event.target.value as Rule["action"])}>
            <option value="direct">Direct</option><option value="proxy">Proxy</option><option value="block">Block</option>
          </select>
        </div>
        <div>
          <label htmlFor="protocol">Protocol</label>
          <select id="protocol" value={draft.protocol} onChange={event => set("protocol", event.target.value as Rule["protocol"])}>
            <option value="both">TCP + UDP</option><option value="tcp">TCP</option><option value="udp">UDP</option>
          </select>
        </div>
      </div>
      {draft.action === "proxy" && <>
        <label htmlFor="rule-proxy">Saved proxy</label>
        <select id="rule-proxy" required value={draft.proxy_id ?? ""} onChange={event => {
          const proxy = proxies.find(item => item.id === event.target.value);
          setDraft(previous => ({ ...previous, proxy_id: proxy?.id, proxy: proxy?.url ?? "" }));
        }}>
          <option value="">{proxies.length ? "Select a proxy" : "No saved proxies"}</option>
          {proxies.map(proxy => <option value={proxy.id} key={proxy.id}>{proxy.name} · {proxy.url}</option>)}
        </select>
        <small>{proxies.length ? "SOCKS5 carries TCP and UDP. HTTP and HTTPS CONNECT carry TCP only." : "Add a proxy in the Proxies section first."}</small>
      </>}
      {draft.action !== "block" && <>
        <label htmlFor="rule-adapter">{draft.action === "proxy" ? "Adapter to reach the proxy" : "Adapter"}</label>
        <select id="rule-adapter" value={adapterValue} onChange={event => {
          const value = event.target.value;
          set("adapter", value.startsWith("named:") ? { kind: "named", name: value.slice(6) } :
            value === "primary" ? { kind: "primary" } : { kind: "default" });
        }}>
          <option value="default">Windows default</option>
          <option value="primary" disabled={!adapterOrder.length}>Primary adapter{adapterOrder.length ? " (" + adapterOrder[0] + ")" : ""}</option>
          {choices.map(name => <option value={"named:" + name} key={name}>{name}{adapters.some(item => item.name === name) ? "" : " (unavailable)"}</option>)}
        </select>
        {draft.action === "proxy" && <small>For a local proxy, select Windows default. Your proxy client controls internet egress.</small>}
      </>}
      <label className="setting-toggle rule-enable"><span>Enable this rule</span>
        <Switch checked={draft.enabled} onCheckedChange={enabled => set("enabled", enabled)} /></label>
      {error && <p className="error" role="alert">{error}</p>}
    </form>
  </Modal>;
}
