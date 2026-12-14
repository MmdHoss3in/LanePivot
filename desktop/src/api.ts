import { invoke, isTauri } from "@tauri-apps/api/core";

export type AdapterSelection =
  | { kind: "default" }
  | { kind: "primary" }
  | { kind: "named"; name: string };

export type Rule = {
  id: string;
  name: string;
  enabled: boolean;
  applications: string;
  hosts: string;
  ports: string;
  protocol: "both" | "tcp" | "udp";
  action: "proxy" | "direct" | "block";
  proxy: string;
  proxy_id?: string;
  adapter: AdapterSelection;
};

export type Profile = {
  rules: Rule[];
  adapter_order: string[];
  default_to_primary: boolean;
  minimize_to_tray: boolean;
};

export type Adapter = { name: string; ipv4: string[]; ipv6: string[] };
export type Runtime = {
  state: "stopped" | "starting" | "running" | "stopping" | "error";
  error?: string;
  unavailable: number;
  unreachable: number;
  limited_tcp: boolean;
  udp_drops: [number, number, number];
  logs: { id: number; line: string }[];
};
export type NamedProfile = { id: string; name: string; rules: Rule[] };
export type SavedProxy = { id: string; name: string; url: string };
export type Workspace = Omit<Profile, "rules"> & {
  revision: number;
  active_profile: string;
  profiles: NamedProfile[];
  proxies: SavedProxy[];
  check_updates_on_startup: boolean;
  dismissed_update?: string;
};
export type Dashboard = { workspace: Workspace; adapters: Adapter[]; runtime: Runtime };
export type ImportSource = "proxifier" | "proxybridge";
export type SourceProfile = { id: string; name: string; selected: boolean };
export type ImportReport = { added: number; duplicates: number; skipped: string[] };
type ImportResult = { workspace: Workspace; report: ImportReport };

export const desktop = isTauri();
export const stopped: Runtime = { state: "stopped", logs: [], unavailable: 0, unreachable: 0, limited_tcp: false, udp_drops: [0, 0, 0] };
export const newId = () => Array.from(crypto.getRandomValues(new Uint8Array(16)), byte => byte.toString(16).padStart(2, "0")).join("");
export const newRule = (): Rule => ({
  id: newId(),
  name: "", enabled: true, applications: "", hosts: "*", ports: "*",
  protocol: "both", action: "direct", proxy: "", adapter: { kind: "default" },
});

export const preview: Dashboard = {
  workspace: {
    revision: 0,
    active_profile: "everyday",
    profiles: [{
      id: "everyday", name: "Everyday",
      rules: [
        { id: "voice", name: "Discord voice", enabled: true, applications: "Discord.exe", hosts: "", ports: "",
          protocol: "both", action: "proxy", proxy: "socks5://127.0.0.1:10808", proxy_id: "local", adapter: { kind: "default" } },
        { id: "browser", name: "Browser over Wi-Fi", enabled: true, applications: "msedge.exe", hosts: "", ports: "",
          protocol: "both", action: "direct", proxy: "", adapter: { kind: "named", name: "Wi-Fi" } },
        { id: "work", name: "Work tools", enabled: true, applications: "teams.exe", hosts: "", ports: "443",
          protocol: "tcp", action: "direct", proxy: "", adapter: { kind: "primary" } },
      ],
    }, { id: "gaming", name: "Gaming", rules: [] }],
    proxies: [{ id: "local", name: "Local SOCKS5", url: "socks5://127.0.0.1:10808" }],
    adapter_order: ["Ethernet", "Wi-Fi"],
    default_to_primary: false,
    minimize_to_tray: true,
    check_updates_on_startup: true,
  },
  adapters: [
    { name: "Ethernet", ipv4: ["192.0.2.12"], ipv6: [] },
    { name: "Wi-Fi", ipv4: ["198.51.100.43"], ipv6: [] },
  ],
  runtime: stopped,
};

export const dashboard = () => invoke<Dashboard>("dashboard");
export const snapshot = () => invoke<Runtime>("runtime_snapshot");
export const save = (workspace: Workspace) => invoke<Workspace>("save_workspace", { workspace });
export const sourceProfiles = (source: ImportSource) => invoke<SourceProfile[]>("list_import_profiles", { source });
export const importProfile = (source: ImportSource, selected: string, revision: number) => invoke<ImportResult>("import_profile", { source, selected, revision });
export const adapters = () => invoke<Adapter[]>("list_adapters");
export const pickExecutable = () => invoke<string | null>("pick_executable");
export const openDiagnosticLog = () => invoke<void>("open_diagnostic_log");
export const checkInstallation = () => invoke<string>("check_installation");
export const testProxy = (id: string) => invoke<string>("test_proxy", { id });
export const exportDiagnostics = () => invoke<string>("export_diagnostics");
export const start = () => invoke<void>("start_engine");
export const stop = () => invoke<void>("stop_engine");
export const checkStartupUpdate = () => invoke<{ version: string } | null>("check_startup_update");
export const installUpdate = (version: string) => invoke<void>("install_update", { version });
