# IdentaBar

**See the Hidden. Verify the Agent. Trust with Proof.**

IdentaBar is a local, zero-telemetry AI agent trust inspector, prompt-injection X-Ray, and [Creduent Open Protocol](https://creduent.idevsec.com) identity client for browsers and VS Code. Created and stewarded by [IDevSec](https://idevsec.com).

See [EVOLUTION.md](./EVOLUTION.md) for a side-by-side comparison of **v1.0 vs v2.0**.

---

## Core Capabilities (v2.0)

1. **AI Security Inspection (Prompt-Injection X-Ray):**
   - **Browser (`content.js`):** Detects suspicious hidden indicators across DOM/CSS hiding (`display:none`, `opacity:0`, `same-color`, `clip-path`, `text-indent`, `user-select:none`), CSS `::before`/`::after` `content:`, open Shadow DOMs, SVG `<text>`/`<title>`/`<desc>`, `aria-label`/`img[alt]`/HTML comments, Unicode Tag smuggling (`U+E0000-U+E007F`), and Bidi/zero-width overrides. Includes live on-page highlighting and an isolated Shadow-DOM Floating HUD.
   - **Copy & Paste-Safe Guard:** Optionally auto-strips invisible Unicode/Bidi sequences on `copy` events and on `paste` inside AI workspaces (`chatgpt.com`, `claude.ai`, `perplexity.ai`, `gemini.google.com`).
   - **VS Code (`xrayDiagnostics.ts`):** Flags Unicode Tag smuggling, Bidi overrides, and suspicious HTML comment patterns inside `SKILL.md`, `AGENTS.md`, `.cursorrules`, `.mcp.json`, and `README.md`, alongside inline `creduent.json` diagnostics.
2. **Multi-Protocol Surface Discovery (`background.js`):**
   - Neutrally discovers and previews `/.well-known/creduent.json`, Google A2A (`/.well-known/agent-card.json`), Anthropic MCP (`/.well-known/mcp.json`), `/.well-known/ai-plugin.json`, `/llms.txt`, `/llms-full.txt`, `/robots.txt` AI crawler rules, WebMCP (`navigator.modelContext`), and `<link rel="alternate" type="text/markdown">` on live domains and `localhost` dev servers.
   - Clearly separates unsigned surfaces (`Unsigned`) and signature-bearing manifests (`Has Sig`) from full Creduent DNS + registry verification (`Registry-Registered`).
3. **Agent Identity Lifecycle & Verification:**
   - Generates local Ed25519 keypairs (OS-backed `vscode.SecretStorage` + `0o600` `.creduent/` storage with `.bak` backups), canonicalizes manifests via RFC 8785 (JCS), runs DNS TXT pre-flight checks, and supports multi-agent workspace profiles, Claim, Import, and Key Rotation.
   - Supports **Offline Verification Mode** using cached registry root keys (explicitly labeled as cached-key verification without live DNS/revocation status) and purges cached attestations immediately on HTTP `410` revocation.

---

## Repository Structure

### `shared/`
Cross-platform cryptographic verification module shared between both clients: RFC 8785 JCS canonicalization, Ed25519 signature validation, and registry/offline attestation verification.

Run `node sync-shared.js` at the root to link `shared/` into both extensions (`--copy` for recursive CI copies).

### `browser-extension/`
Manifest V3 extension with a 3-tab dark-glass popup (`Overview`, `X-Ray`, `Surfaces`), DevTools verification playground, Trust Score Ring, Shareable Markdown Audit export, and inline trust pills on GitHub, Hugging Face, and npm.

- **Build browser targets:** Run `node build-ext.js` to generate clean target bundles in `dist/chrome/` (Chrome, Edge, Brave, Arc, Opera), `dist/firefox/` (Firefox 142+ / Mozilla AMO), and `dist/safari/` (Safari WebKit).
- **Browser Extension Idea Originator:** [Madhura Suryawanshi](https://www.linkedin.com/in/madhura-suryawanshi-9ba285309/)
- **Available on:** [Mozilla Add-ons](https://addons.mozilla.org/en-US/firefox/addon/identabar/) | Chrome Web Store (pending) | Microsoft Edge Add-ons (pending)

### `vscode-extension/`
Desktop extension for VS Code and VSCodium (`v1.74.0+`) featuring Workspace Agents, Detected Frameworks (`package.json`, `requirements.txt`, `pyproject.toml`, `Cargo.toml` across Python, JS/TS, Rust, and MCP SDKs), Registries, inline X-Ray diagnostics, and identity lifecycle commands.

- **Available on:** [Visual Studio Marketplace](https://marketplace.visualstudio.com/items?itemName=IDevSec.identabar) | [Open VSX Registry](https://open-vsx.org/extension/IDevSec/identabar)

---

## Privacy & Outbound Network Requests

IdentaBar runs **100% locally with zero telemetry**, zero analytics, and zero external LLM API calls (`data_collection_permissions: { required: ["none"] }`).

The only outbound network requests made by the extension are:
1. **Active Origin Discovery (`background.js`):** Fetches `/.well-known/creduent.json`, `/.well-known/agent-card.json`, `/.well-known/mcp.json`, `/.well-known/ai-plugin.json`, `/llms.txt`, `/llms-full.txt`, and `/robots.txt` on the visited domain.
2. **Creduent Registry Lookup:** Queries `https://creduent.idevsec.com` (or your configured `identabar.registryUrl`, HTTPS required outside `localhost`) to fetch agent attestations and the registry public key.

No visited page text, clipboard contents, or workspace source files are ever transmitted to external servers.

---

## Local Build & Verification

```bash
node sync-shared.js
node build-ext.js
node --test tests/release-readiness.test.mjs
python tests/playwright_xray_test.py
cd vscode-extension && npm run compile
```

---

## Authors & Credits

- **Creator, Architect & Lead Developer:** [Kashish Kanojia](https://github.com/cyberfascinate) *(VS Code client, [`v2.0`](./EVOLUTION.md#v20-the-security-discovery--lifecycle-leap-v200) Prompt-Injection X-Ray, Multi-Protocol Surface Discovery, Identity Lifecycle, and Creduent verification architecture)*
- **Browser Extension Idea Originator ([`v1.0`](./EVOLUTION.md#v10-the-foundation-v100---v120)):** [Madhura Suryawanshi](https://www.linkedin.com/in/madhura-suryawanshi-9ba285309/) *(initial Creduent browser trust-badge concept)*
- **Stewardship:** [IDevSec](https://idevsec.com)

See [AUTHORS.md](./AUTHORS.md) for full project attribution details.

---

## Licensing

Apache 2.0 - See the [LICENSE](./LICENSE) file for the full legal text.

Copyright 2026 IDevSec
