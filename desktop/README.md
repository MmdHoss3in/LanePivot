# LanePivot desktop

The Windows app pairs a React and Glisse dashboard with a Tauri host and a Rust
routing worker. See the [project README](../README.md) for installing, routing
rules, importing profiles, and building a release.

The dashboard starts with ordinary Windows permissions. Clicking Start checks
the installed WinDivert runtime, then asks Windows to elevate the bundled
worker. Private local pipes carry the active routing profile, log output and
stop signal. The GUI stores profiles and proxies under
<code>%APPDATA%\com.lanepivot.desktop</code>.

Use <code>npm run dev</code> for the browser preview with synthetic data. Use
<code>npm run build</code> for the TypeScript and Vite production build. With the
worker staged, run Cargo tests in <code>desktop/src-tauri</code> for migration,
import, profile persistence and release metadata validation.
