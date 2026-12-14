<p align="center">
  <img src="desktop/public/lanepivot.png" width="112" alt="LanePivot logo">
</p>

<h1 align="center">LanePivot</h1>

<p align="center">Per-app TCP and UDP routing for Windows</p>

<p align="center">
  <a href="https://github.com/MmdHoss3in/LanePivot/releases/latest"><img src="https://img.shields.io/github/v/release/MmdHoss3in/LanePivot?label=download&color=1878d8" alt="Download the latest LanePivot release"></a>
</p>

LanePivot gives each application its own route. Send Discord through a local
SOCKS5 proxy, bind a browser or game to another network adapter, or block
specific destinations. LanePivot uses the Windows interfaces you already have
and runs its WinDivert packet capture in a separate elevated worker.

## Screenshots

![LanePivot routing rules with example applications, proxy and direct routes](docs/images/rules.png)

<details>
<summary>Profiles, proxies, and settings</summary>

![Named profiles and the active profile](docs/images/profiles.png)

![Reusable SOCKS5 proxy endpoint](docs/images/proxies.png)

![Adapter priority, tray preferences, and the startup update setting](docs/images/settings.png)

</details>

## Features

| Feature | Behavior |
| --- | --- |
| Per-app rules | Match executable names or paths, target hosts, ports, and TCP or UDP. The first enabled match wins. |
| Proxy, Direct, and Block | Use a SOCKS5, HTTP CONNECT, or HTTPS CONNECT proxy, select a Windows adapter for a direct route, or drop matching traffic. SOCKS5 supports TCP and UDP when the proxy supports UDP association. |
| Profiles and saved proxies | Keep separate rule sets for different tasks. Reuse an endpoint in multiple profiles and change it in one place. |
| Live changes | Apply edits and profile switches to new TCP connections and subsequent UDP traffic. Reconnect existing TCP sessions to apply the new route. |
| Multiple adapters | Choose any available adapter in a rule. Optionally forward unmatched connections through the primary adapter. |
| Rule import | Read saved Proxifier and ProxyBridge profiles from their Windows profile folders. Compatible rules are appended in source order. The import summary reports duplicates and unsupported entries. |
| System tray | Close hides the window to the tray and keeps routing active. Minimize sends it to the taskbar. Click the tray icon or select Show to restore the window. Choose Quit to stop routing and exit. |

## Install

1. Use **Windows 11 x64**. For a fresh PC or a network that cannot reach
   Microsoft, choose **LanePivot_…_x64-offline-setup.exe** when available.
   It contains the Microsoft WebView2 standalone runtime. The smaller
   **LanePivot_…_x64-setup.exe** downloads a bootstrapper if WebView2 is missing.
2. Download your preferred installer from
   [GitHub Releases](https://github.com/MmdHoss3in/LanePivot/releases/latest).
   Use the SHA-256 file in the release to check the download. The installer
   requests Administrator approval for a machine-wide install and includes the
   x64 WinDivert DLL and signed driver. ProxyBridge and Proxifier are optional
   sources for importing rules.
3. Open LanePivot. The first time you click **Start**, approve the Windows
   prompt for its routing worker. WinDivert loads its driver on demand.
   For proxy rules, start your own proxy service first. A local address such as
   127.0.0.1 refers to the PC running LanePivot. A Direct rule needs no proxy.

If Windows reports a missing WebView2Loader.dll, run the full installer again
and select **Add/Reinstall components** for the same version. The loader belongs
beside the desktop executable. Copying that executable alone will not work.
Check Windows Security protection history if a file disappears after setup.

If you used RouteForge, quit its routing session before opening LanePivot.
On first launch, LanePivot copies the saved profiles, proxies, rules and
adapter preferences into its own settings directory. The old installation
remains visible in Windows Installed apps.

## Quick start

1. In **Proxies**, add a local SOCKS5 endpoint such as <code>socks5://127.0.0.1:10808</code>.
   Keep your local proxy running when you use a loopback endpoint.
2. In **Rules**, add a **Proxy** rule for <code>Discord.exe; DiscordSystemHelper.exe</code>
   and select your saved proxy. Choose **Windows default** for a loopback proxy.
   The proxy client's own upstream connection determines its physical adapter.
3. Add a **Direct** rule for <code>msedge.exe</code> and choose the adapter you want Edge to use.
4. Leave **Target hosts** and **Target ports** blank to match any host and port.
   Click **Start**, approve the Windows prompt for the worker, and wait for
   **Running**. Open the apps and check **Activity** for the selected routes.

When a rule would send a connection back to its own proxy endpoint, LanePivot
considers the next matching rule. For configured loopback proxies, LanePivot
also skips Proxy rules for the process that owns the proxy listener. Direct
and Block rules still apply. If a separate process handles your proxy's remote
connection, add a Direct rule for that process above any broad Proxy rules.

### Hostnames and adapter priority

- Use exact hostnames, wildcard hostnames such as <code>*.example.com</code>,
  IP addresses or IP ranges. Wildcard matching uses the Windows DNS Client
  cache. A connection can precede the cache refresh, and different hostnames
  can share an IP address.
- With two or more adapters ranked in **Settings**, Start sets Windows interface
  metrics. Primary gets <code>1</code>, and the other ranks end at <code>9999</code>.
  With four adapters the values are <code>1</code>, <code>9997</code>,
  <code>9998</code>, and <code>9999</code>.
- Zero or one ranked adapter leaves Windows metrics alone. Dropping below two
  while routing, stopping, or quitting returns managed adapters to Automatic.
  Forced termination of the elevated worker or loss of power can interrupt that
  cleanup.
- If a ranked adapter is unavailable, priority changes pause. A rule requiring
  an unavailable adapter blocks matching traffic. LanePivot checks for recovery
  every five seconds. This also applies to the primary route for unmatched
  traffic if you opted into it.

## Updates

**Settings → Check for updates on startup** controls a single background check
against this repository's latest stable GitHub release. Failed checks are quiet
and can run again on the next launch.

| Option | What happens |
| --- | --- |
| **Update now** | Download the release installer and verify its size and SHA-256 digest against GitHub's release metadata. LanePivot then stops routing and opens the installer for Windows approval. |
| **Remind Later** | Dismiss the dialog for this launch. |
| **Don't show again** | Dismiss reminders for this version. Newer releases can still be offered. |

## Build from source

Build on Windows with Rust, Node.js, npm, and the
[Tauri Windows prerequisites](https://v2.tauri.app/start/prerequisites/).
The standard x64 MSVC target works with Visual Studio Build Tools.

```powershell
cargo test --locked
cargo build --release --locked
.\desktop\stage-engine.ps1

Set-Location .\desktop
npm ci
npm run build
npm run tauri build -- --target x86_64-pc-windows-msvc --bundles nsis
```

The NSIS installer is under <code>desktop/src-tauri/target/&lt;target&gt;/release/bundle/nsis</code>.
The staging script fetches the pinned WinDivert binaries and corresponding
source from the upstream release. To use an already verified copy of the
WinDivert x64 files, pass its directory as <code>-WinDivertDirectory</code>.
To preview the interface with example data, run <code>npm run dev</code> from
<code>desktop</code>.

For the x64 GNU build, use the same target for the desktop tests and bundle.
Run the following from the desktop directory after staging the engine.

```powershell
npm run tauri build -- --target x86_64-pc-windows-gnu --bundles nsis
$env:PATH = "$(Resolve-Path .\src-tauri\target\x86_64-pc-windows-gnu\release);$env:PATH"
cargo test --manifest-path .\src-tauri\Cargo.toml --release --locked --target x86_64-pc-windows-gnu
.\build-offline.ps1 -WebViewInstaller 'C:\Downloads\MicrosoftEdgeWebView2RuntimeInstallerX64.exe'
```

Use the [Microsoft x64 standalone installer](https://go.microsoft.com/fwlink/?linkid=2124701).
The script checks its Microsoft signature, reuses the generated NSIS template,
and places both packages and SHA-256 checksums in the project's release folder.
Keep the smaller installer available under the standard filename for automatic updates.

To publish an update, tag a stable release such as <code>v0.5.1</code> and attach
the matching <code>LanePivot_0.5.1_x64-setup.exe</code> as a GitHub Release asset.
The updater uses GitHub's published SHA-256 asset digest. Run the Rust tests and
test startup, routing, and Stop before publishing.

## Support

Open **Diagnostics → Verify files** to check the engine and WinDivert files
without loading the driver. **Run test** checks the selected saved proxy using
Windows default routing. It requests a TCP tunnel to 1.1.1.1 on port 443 and,
for SOCKS5, a DNS reply for example.com via 1.1.1.1 on UDP port 53. A blocked
test destination can fail even when other destinations work. This test does
not validate a particular app rule or a Discord voice server.

**Export report** opens a local text file containing version information,
integrity status, routing state and counters. Review it before sharing.
If the UI cannot start, check
<code>%LOCALAPPDATA%\com.lanepivot.desktop\logs\diagnostics.log</code>.
Missing loader errors can occur before Windows starts the application.


If Start reports `FWP_E_IN_USE`, check the WinDivert and ProxyBridge service
details shown in the error. If it names a running **ProxyBridge Service**,
stop that service in Windows Services and try Start again. If the error
continues, restart Windows and try LanePivot before starting other tools that
use WinDivert.

During a normal Stop, Activity reports whether the WinDivert handle and the
routing worker were cleaned up. Use **Activity → Open diagnostic log** to view
timestamped lifecycle records from previous sessions. Connection destinations
stay in the live Activity view. The shared WinDivert driver can remain loaded
while other applications use it.

Report issues in [GitHub Issues](https://github.com/MmdHoss3in/LanePivot/issues).
Include the LanePivot version, your Windows version, the rule type, and the
relevant Activity lines. Keep proxy credentials and private addresses out of
public reports.

Third-party notices are in [THIRD_PARTY_NOTICES.txt](THIRD_PARTY_NOTICES.txt)
and the [WinDivert notice](third_party/windivert/NOTICE.txt). The installer
includes the WinDivert license and corresponding source in <code>third-party</code>.

## Stars

<a href="https://github.com/MmdHoss3in/LanePivot/stargazers"><img src="https://img.shields.io/github/stars/MmdHoss3in/LanePivot?style=social" alt="GitHub stars for LanePivot"></a>
