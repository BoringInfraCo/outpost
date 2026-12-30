<p align="center">
  <img src="apps/menubar/Sources/OutpostKit/Resources/Assets.xcassets/OutpostAppIcon.appiconset/icon_256x256.png" width="96" alt="">
</p>
<h1 align="center">Outpost</h1>
<p align="center">A local security monitor for developer Macs.</p>
<p align="center">
  <a href="https://github.com/BoringInfraCo/outpost/releases/latest">Download for macOS</a> ·
  <a href="#install">Install</a> ·
  <a href="LICENSE">MIT License</a>
</p>

See which developer tools are installed, how your AI agents and MCP servers are configured, and which processes are listening on network ports. Open a finding from the menu bar, review the evidence, then recheck after you make a change.

Outpost scans offline. No account, admin privileges or Full Disk Access required. Background monitoring and network advisory updates are opt-in.

## Install

On **macOS 14 or later**, install the menu bar app and CLI together with Homebrew.

```sh
brew install --cask boringinfraco/tap/outpost
```

Or [download the signed DMG](https://github.com/BoringInfraCo/outpost/releases/latest) and drag Outpost into Applications.

## First scan

1. Open Outpost from Applications and click the tower in the menu bar.
2. If prompted, go to **Settings → General → Start session daemon**.
3. Choose **Start first scan**. In **Overview**, open **Checks complete** to see what the scan covered. Skipped or partial checks can leave gaps even when there are no open findings.

With the daemon running, you can also review results in your terminal.

```sh
outpost status
outpost findings --state open
outpost inventory --json
```

<details>
<summary>Other CLI install options</summary>

These commands install the CLI. Live queries still require the daemon started from the desktop app.

**curl** · [Review the installer](https://boringinfra.company/outpost/install.sh)

```sh
curl -fsSL https://boringinfra.company/outpost/install.sh | sh
export PATH="$HOME/.local/bin:$PATH"
```

**Nix** with flakes enabled

```sh
nix profile add github:BoringInfraCo/outpost/v0.1.3#outpost
```

</details>

## Security

Outpost reports findings and suggests fixes. You decide what to change. To report a vulnerability in Outpost, [open a private security advisory](https://github.com/BoringInfraCo/outpost/security/advisories/new).
