# IdentaBar - Product Roadmap

IdentaBar is the client verification and AI security inspection suite for the open agentic web and the Creduent protocol. It surfaces cryptographic agent trust signals, protocol manifests, and local prompt-injection checks in both the browser and VS Code.

> [!NOTE]
> **Status:** Phase 1 & `v1.2.0` (`creduent://` migration) complete. `v2.0` in active local development.
> Refer to sub-roadmaps for extension-specific details: [VS Code Extension](vscode-extension/ROADMAP.md) | [Browser Extension](browser-extension/ROADMAP.md)

---

## Roadmap Overview

```
+------------------+-------------------+-------------------+
|     PHASE 1      |     PHASE 2       |     PHASE 3       |
|  Core            |  v2.0 X-Ray,      |  Platform Trust   |
|  Foundations     |  Multi-Protocol   |  & Offline Mode   |
|  (Complete)      |  & Cross-Browser  |  (v2.1+)          |
+------------------+-------------------+-------------------+
```

---

## Phase 1: Core Client Foundations - Complete

**Goal:** Build and release stable, cryptographically correct verification clients for web browsers and VS Code.

- [x] **Unified Cryptographic Engine:** Standardized Ed25519 validation and JCS canonicalization (RFC 8785) into a single cross-platform `shared/` module used identically by both clients.
- [x] **IANA `creduent://` URI Migration (`v1.2.0`):** Updated client resolution and DevTools parsing to `creduent://` and `/.well-known/creduent.json` while preserving backward compatibility for legacy `agent://` URIs.
- [x] **Browser Extension (Manifest V3):** Real-time trust badges in the toolbar, live registry lookups against `creduent.idevsec.com`, and a DevTools verification playground.
- [x] **VS Code Extension:** Workspace `creduent.json` scanner, live Ed25519 verification via Node.js native `crypto`, status bar badge, Explorer panel, zero-trust task gating, and identity initialization wizard.
- [x] **AI Framework Detection & One-Click Registration (VS Code):** Automatic scanning of `package.json`, `requirements.txt`, and `pyproject.toml` with inline registration defaults.
- [x] **Store Releases:** Published on Mozilla Add-ons (`creduent-verifier@idevsec.com`), Visual Studio Marketplace (`IDevSec.identabar`), and Open VSX Registry.
- [x] **Security Hardening:** `0o600` key file permissions, registry fetch timeouts, and startup task gating.

---

## Phase 2: Local Prompt-Injection X-Ray, Multi-Protocol & Cross-Browser (`v2.0`)

**Goal:** Unify local DOM/IDE prompt-injection inspection, multi-protocol AI surface discovery, and zero-warning cross-browser distribution.

- [x] **Local Prompt-Injection X-Ray:** Zero-telemetry client-side detection of hidden DOM/CSS/Shadow DOM/SVG/Unicode prompt traps with live on-page highlighting.
- [x] **Multi-Protocol Surface Discovery:** Neutral inspection of `creduent.json`, Google A2A (`agent-card.json`), Anthropic MCP (`mcp.json`), `llms.txt` / `llms-full.txt`, `ai-plugin.json`, and AI crawler policies (`robots.txt`).
- [ ] **Cross-Browser Packaging & Store Expansion:** Clean builds (`dist/chrome`, `dist/firefox`, `dist/safari`) ready; store submissions for Chrome Web Store, Microsoft Edge Add-ons, and Firefox AMO pending.
- [x] **Local Cache TTL & Expiry Indicators:** 5-minute resolution cache TTL and 7-day pre-expiry attestation warnings.
- [x] **Inline Editor Diagnostics (VS Code):** Problems-panel diagnostics for `creduent.json` validation and hidden prompt-injection patterns in workspace markdown/config files.

---

## Phase 3: Platform Trust & Offline Verification (`v2.1+`)

**Goal:** Extend trust signals to public code/model platforms and support resilient offline verification.

- [x] **Public Platform Trust Cards:** Non-obtrusive inline trust indicators on GitHub repositories, Hugging Face model cards, and npm package pages.
- [x] **Offline Verification Mode:** Cache the Creduent registry root public key locally and fall back to purely offline Ed25519 validation when the registry is unreachable.
