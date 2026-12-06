# LanePivot desktop

The Windows app pairs a React and Glisse dashboard with a Tauri host and a Rust
routing worker. See the [project README](../README.md) for installing, routing
rules, importing profiles, and building a release.

The dashboard starts with ordinary Windows permissions. Clicking Start checks
for WinDivert next to the routing worker. The installer places both there and
Windows asks for approval to start the elevated worker. Private local pipes
carry the active routing profile, log output and stop signal. The GUI stores
profiles and proxies under
<code>%APPDATA%\com.lanepivot.desktop</code>.

Use <code>npm run dev</code> for the browser preview with synthetic data. Use
<code>npm run build</code> for the TypeScript and Vite production build. With the
worker staged, run Cargo tests in <code>desktop/src-tauri</code> for migration,
import, profile persistence and release metadata validation.

## Driver restart check

The engine unit tests cover repeated cancellation and stopping an active TCP
relay. With WinDivert already loaded, the following optional Administrator
PowerShell check opens and closes 100 handles while alternating between idle
receive and synthetic loopback UDP. It leaves the driver service and other
network services in their existing state.

```powershell
$env:LANEPIVOT_TEST_WINDIVERT_DLL = 'C:\Program Files\LanePivot\engine\WinDivert.dll'
cargo test --locked native_win_divert_reopens -- --ignored
```
