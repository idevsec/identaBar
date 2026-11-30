# IdentaBar Evolution: v1.0 to v2.0

**IdentaBar** evolved from a single-protocol Creduent manifest verifier (`v1.0`) into a local, zero-telemetry **AI Security Inspector, Multi-Protocol Surface Discovery Tool, and Agent Identity Lifecycle Client** (`v2.0`).

---

## Side-by-Side Comparison: v1.0 vs v2.0

| Capability | IdentaBar v1.0 (`v1.0.0` - `v1.2.0`) | IdentaBar v2.0 (`v2.0.0`) |
| :--- | :--- | :--- |
| **Core Positioning** | Creduent protocol verifier & trust badge client | **See the Hidden. Verify the Agent. Trust with Proof.** |
| **Browser Popup UI** | Single-scroll status view | **3-Tab Dark-Glass Security HUD** (`Overview`, `X-Ray`, `Surfaces`), `0-100` Trust Score Ring, Quick Stat Strip, and `Copy Audit Report (Markdown)` |
| **On-Page Experience** | Toolbar badge + `<meta name="creduent-agent">` scan | **Shadow-DOM Floating HUD Pill** + expandable mini-drawer + inline trust pills on **GitHub, Hugging Face, and npm** |
| **Prompt-Injection Defense** | Not present | **6-Vector Prompt-Injection X-Ray**: DOM/CSS hiding, `::before`/`::after` `content:`, open Shadow DOM, SVG `<text>`/`<title>`/`<desc>`, ARIA/`img[alt]`/comments, Unicode Tag (`U+E0000-U+E007F`) & Bidi overrides, `Highlight` / `Locate`, and 1-click `Test` demo |
| **Clipboard Protection** | Not present | **Copy & Paste-Safe Guard** (`Auto-Strip: ON/OFF`) sanitizing invisible Unicode/Bidi payloads on `copy` and on `paste` inside AI chats (`chatgpt.com`, `claude.ai`, `perplexity.ai`, `gemini.google.com`) |
| **Protocol & Surface Discovery** | `/.well-known/creduent.json` & legacy `agent.json` (`creduent://` in `v1.2.0`) | Neutral discovery + inline previews for **Creduent, Google A2A (`agent-card.json`), Anthropic MCP (`mcp.json`), `ai-plugin.json`, `/llms.txt`, `/llms-full.txt`, `/robots.txt` AI rules, WebMCP (`navigator.modelContext`), and Markdown Alternates** |
| **Local Dev & Platform Context** | Skipped `localhost` / `127.0.0.1` | Scans **`localhost` / `127.0.0.1`** dev servers + detects GitHub repos, Hugging Face models, npm packages, ArXiv HTML, AI chats, and MCP/Skill hubs (`mcp.so`, `smithery.ai`, `glama.ai`, `cursor.directory`, `skills.sh`) |
| **VS Code Diagnostics** | Registry verification & status bar only | **Inline Problems-Panel X-Ray** (`xrayDiagnostics.ts`) for `creduent.json` + `SKILL.md`, `AGENTS.md`, `.cursorrules`, `.mcp.json`, and `README.md` |
| **Framework Onboarding** | 7 basic JS/Python indicators | Boundary-aware detection across **`package.json`, `requirements.txt`, `pyproject.toml`, and Rust `Cargo.toml`** (LangChain, CrewAI, PydanticAI, Mastra, MCP SDKs, `rig-core`, `rmcp`, `kalosm`, etc.) |
| **Identity Lifecycle & Keystore** | Single `.creduent/creduent.json` + `0o600` `private.pem` | **OS-backed `vscode.SecretStorage`**, overwrite `.bak` backups, **multi-agent profiles**, explicit **3-state badges** (`Local`, `Domain-Verified`, `Registry-Registered`), **Claim, Import, Key Rotation**, 3s DNS timeout, and HTTPS-only production enforcement |
| **Offline & Revocation** | Online registry required | **Offline Verification Mode** via cached registry root key + immediate **HTTP `410` revocation cache purge** |
| **Cross-Browser Builds** | Single shared `manifest.json` | **`build-ext.js`** generating clean `dist/chrome`, `dist/firefox`, and `dist/safari` bundles + **Identity Bar** vector icon |
| **Automated Verification** | TypeScript compile check | **`11/11` Node release-readiness tests** (crypto, live HTTP 410, key rotation, URL audit, package parsing, lifecycle) + **`4/4` Playwright Chromium X-Ray fixtures** |

---

## v1.0: The Foundation (`v1.0.0` - `v1.2.0`)
- Established the shared Ed25519 + RFC 8785 (JCS) engine (`shared/verification.js`).
- Launched the initial Firefox Add-on, Visual Studio Marketplace (`IDevSec.identabar`), and Open VSX releases.
- Completed the IANA `creduent://` URI and `/.well-known/creduent.json` migration (`v1.2.0`).

## v2.0: The Security, Discovery & Lifecycle Leap (`v2.0.0`)
- Unites **AI Security Inspection**, **Multi-Protocol Surface Discovery**, and **Creduent Identity Lifecycle** into one 100% local, zero-telemetry client (`data_collection_permissions: { required: ["none"] }`).
- Gives every developer immediate standalone security value (prompt-injection X-Ray, clipboard sanitization, and surface previews) while providing a 1-click path (`npx @idevsec/creduent-cli init --auto-dns` or VS Code registration) to turn unsigned AI surfaces into verifiable `creduent://` identities.

