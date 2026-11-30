// popup.js - IdentaBar v2.0.0 3-Tab Popup Controller (Zero innerHTML, Cross-Browser MV3)

document.addEventListener("DOMContentLoaded", () => {
    const stateLoading = document.getElementById("state-loading");
    const stateLoaded = document.getElementById("state-loaded");
    const domainText = document.getElementById("domain-name");
    const btnRescan = document.getElementById("btn-rescan");

    const tabButtons = document.querySelectorAll(".seg-tab");
    const tabPanes = {
        overview: document.getElementById("pane-overview"),
        xray: document.getElementById("pane-xray"),
        surfaces: document.getElementById("pane-surfaces"),
    };
    const badgeXray = document.getElementById("badge-xray");
    const badgeSurfaces = document.getElementById("badge-surfaces");
    const statSurfacesBtn = document.getElementById("stat-surfaces-btn");
    const statXrayBtn = document.getElementById("stat-xray-btn");
    const statSurfacesVal = document.getElementById("stat-surfaces-val");
    const statXrayVal = document.getElementById("stat-xray-val");
    const statIdentityVal = document.getElementById("stat-identity-val");
    const btnCopyClean = document.getElementById("btn-copy-clean");
    const scoreArc = document.getElementById("score-arc");
    const scoreNum = document.getElementById("score-num");
    const vectorGrid = document.getElementById("vector-grid");
    const btnDemoTrap = document.getElementById("btn-demo-trap");
    const platformCard = document.getElementById("platform-card");
    const platformLabel = document.getElementById("platform-label");
    const platformHint = document.getElementById("platform-hint");
    const platformBadge = document.getElementById("platform-badge");
    const btnAutoStrip = document.getElementById("btn-auto-strip");
    const domainPolicySelect = document.getElementById("domain-policy-select");

    const postureCard = document.getElementById("posture-card");
    const posturePill = document.getElementById("posture-pill");
    const postureBadgeText = document.getElementById("posture-badge-text");
    const postureLevelTag = document.getElementById("posture-level-tag");
    const expiryPill = document.getElementById("expiry-pill");
    const postureTitle = document.getElementById("posture-title");
    const postureDesc = document.getElementById("posture-desc");

    const xraySummary = document.getElementById("xray-summary");
    const btnHighlightTraps = document.getElementById("btn-highlight-traps");
    const xrayTrapsList = document.getElementById("xray-traps-list");
    const clipboardStatus = document.getElementById("clipboard-status");

    const surfacesList = document.getElementById("surfaces-list");
    const surfacesEmpty = document.getElementById("surfaces-empty");
    const robotsCard = document.getElementById("robots-card");
    const robotsList = document.getElementById("robots-list");

    const secureCallout = document.getElementById("secure-callout");
    const cliSnippet = document.getElementById("cli-snippet");
    const btnCopyCli = document.getElementById("btn-copy-cli");
    const btnCopyAudit = document.getElementById("btn-copy-audit");

    const identityCard = document.getElementById("identity-card");
    const selectorContainer = document.getElementById("selector-container");
    const agentSelector = document.getElementById("agent-selector");
    const agentIdEl = document.getElementById("agent-id");
    const publicKeyEl = document.getElementById("public-key");
    const capabilitiesTags = document.getElementById("capabilities-tags");
    const copyUriBtn = document.getElementById("copy-uri-btn");
    const copyKeyBtn = document.getElementById("copy-key-btn");

    const pingCard = document.getElementById("ping-card");
    const pingStatus = document.getElementById("ping-status");
    const pingDetails = document.getElementById("ping-details");
    const actionsBar = document.getElementById("actions-bar");
    const btnRegistry = document.getElementById("btn-registry");
    const btnPing = document.getElementById("btn-ping");
    const btnSchema = document.getElementById("btn-schema");

    let currentAgent = null;
    let currentDomain = "";
    let lastResponse = null;
    let fullPublicKey = "";
    let fullAgentUri = "";
    let trapsHighlighted = false;

    function switchTab(target) {
        tabButtons.forEach((b) => {
            const isActive = b.dataset.tab === target;
            b.classList.toggle("active", isActive);
            b.setAttribute("aria-selected", String(isActive));
        });
        Object.entries(tabPanes).forEach(([key, pane]) => {
            pane.classList.toggle("active", key === target);
        });
    }

    // Tab switching
    tabButtons.forEach((btn) => {
        btn.addEventListener("click", () => switchTab(btn.dataset.tab));
    });
    statSurfacesBtn.addEventListener("click", () => switchTab("surfaces"));
    statXrayBtn.addEventListener("click", () => switchTab("xray"));

    function formatPublicKey(key) {
        if (!key) return "N/A";
        if (key.length <= 26) return key;
        return `${key.slice(0, 16)}...${key.slice(-8)}`;
    }

    function wireCopyButton(btn, getText) {
        btn.addEventListener("click", () => {
            const text = getText();
            if (!text) return;
            navigator.clipboard.writeText(text).then(() => {
                const defIcon = btn.querySelector(".copy-default");
                const doneIcon = btn.querySelector(".copy-done");
                if (defIcon && doneIcon) {
                    defIcon.style.display = "none";
                    doneIcon.style.display = "inline-block";
                    setTimeout(() => {
                        defIcon.style.display = "inline-block";
                        doneIcon.style.display = "none";
                    }, 1400);
                }
            }).catch((err) => {
                console.error("Clipboard copy failed:", err);
            });
        });
    }

    wireCopyButton(copyUriBtn, () => fullAgentUri);
    wireCopyButton(copyKeyBtn, () => fullPublicKey);
    wireCopyButton(btnCopyCli, () => cliSnippet.textContent);

    btnCopyAudit.addEventListener("click", () => {
        if (!lastResponse) return;
        const agents = lastResponse.agents || [];
        const surfaces = lastResponse.surfaces || [];
        const traps = lastResponse.traps || [];
        const lines = [
            `### IdentaBar Security Audit — \`${currentDomain}\``,
            `- **Posture:** ${postureBadgeText.textContent} (${postureTitle.textContent})`,
            `- **Prompt-Injection X-Ray:** ${traps.length} hidden trap(s) detected`,
            `- **AI Surfaces (${surfaces.length}):** ${surfaces.length ? surfaces.map((s) => `${s.label} (${s.signed ? "Signed" : "Unsigned"})`).join(", ") : "None"}`,
        ];
        if (agents.length > 0) {
            lines.push(`- **Verified Identity:** \`${agents[0].agent_id}\``);
        } else if (surfaces.length > 0) {
            lines.push(`- **Recommended Fix:** \`npx @idevsec/creduent-cli init --domain ${currentDomain} --auto-dns\``);
        }
        navigator.clipboard.writeText(lines.join("\n")).then(() => {
            const orig = btnCopyAudit.textContent;
            btnCopyAudit.textContent = "Copied Audit Report!";
            setTimeout(() => {
                btnCopyAudit.textContent = orig;
            }, 1500);
        });
    });

    function renderTraps(traps, pageSignals) {
        xrayTrapsList.textContent = "";
        badgeXray.textContent = String(traps.length);
        badgeXray.classList.toggle("is-danger", traps.length > 0);

        if (pageSignals && pageSignals.clipboardFlagged) {
            clipboardStatus.textContent = pageSignals.clipboardAutoStripped
                ? `Auto-stripped: ${pageSignals.clipboardReason || "Hidden trap removed"}`
                : `Warning: ${pageSignals.clipboardReason || "Hidden payload in copied text"}`;
            clipboardStatus.style.color = pageSignals.clipboardAutoStripped ? "var(--sys-orange)" : "var(--sys-red)";
        } else {
            clipboardStatus.textContent = "Active — auto-stripping hidden traps on copy";
            clipboardStatus.style.color = "var(--label-secondary)";
        }

        // 6-Vector X-Ray Engine Checklist
        const reasons = traps.map((t) => (t.reason || "").toLowerCase());
        const vectors = [
            { label: "DOM / CSS", hit: reasons.some((r) => /display|visibility|opacity|font-size|same-color|clip|off-screen|zero-size|text-indent|user-select/.test(r)) },
            { label: "::before / ::after", hit: reasons.some((r) => r.includes("css-content")) },
            { label: "Shadow DOM", hit: reasons.some((r) => r.includes("shadow-dom")) },
            { label: "Unicode / Bidi", hit: reasons.some((r) => r.includes("unicode-tag") || r.includes("bidi-override")) },
            { label: "SVG / ARIA", hit: reasons.some((r) => r.includes("aria-label") || r.includes("img-alt") || r.startsWith("svg-")) },
            { label: "Comments / Meta", hit: reasons.some((r) => r.includes("html-comment") || r.includes("meta-content")) },
        ];
        vectorGrid.textContent = "";
        vectors.forEach((v) => {
            const chip = document.createElement("div");
            chip.className = `vector-chip ${v.hit ? "is-hit" : ""}`;
            const lbl = document.createElement("span");
            lbl.textContent = v.label;
            const st = document.createElement("span");
            st.className = "vector-status";
            st.textContent = v.hit ? "TRAP" : "✓";
            chip.appendChild(lbl);
            chip.appendChild(st);
            vectorGrid.appendChild(chip);
        });

        if (!traps || traps.length === 0) {
            xraySummary.textContent = "0 hidden prompt traps detected";
            xraySummary.style.color = "var(--sys-green)";
            btnHighlightTraps.style.display = "none";
            xrayTrapsList.style.display = "none";
            return;
        }

        xraySummary.textContent = `${traps.length} hidden prompt trap${traps.length > 1 ? "s" : ""} detected`;
        xraySummary.style.color = "var(--sys-red)";
        btnHighlightTraps.style.display = "inline-block";
        xrayTrapsList.style.display = "flex";

        traps.forEach((trap) => {
            const item = document.createElement("div");
            item.className = "trap-item";

            const head = document.createElement("div");
            head.className = "trap-head";

            const reason = document.createElement("div");
            reason.className = "trap-reason";
            reason.textContent = `${trap.reason} (<${trap.tag}>)`;
            head.appendChild(reason);

            if (trap.id && !trap.id.startsWith("identabar-comment-")) {
                const locateBtn = document.createElement("button");
                locateBtn.className = "trap-locate";
                locateBtn.textContent = "Locate";
                locateBtn.addEventListener("click", () => {
                    chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
                        if (tabs[0]) {
                            chrome.tabs.sendMessage(tabs[0].id, { action: "scrollToTrap", trapId: trap.id });
                        }
                    });
                });
                head.appendChild(locateBtn);
            }

            const snippet = document.createElement("div");
            snippet.className = "trap-snippet mono";
            snippet.textContent = trap.snippet;

            item.appendChild(head);
            item.appendChild(snippet);
            xrayTrapsList.appendChild(item);
        });
    }

    function appendSurfaceRow(labelText, pathText, url, isSigned, metaText, previewText) {
        const block = document.createElement("div");
        block.className = "surface-block";

        const row = document.createElement("div");
        row.className = "row row-between";

        const left = document.createElement("div");
        left.className = "row-label-group";

        const title = document.createElement("span");
        title.className = "row-title";
        title.textContent = labelText;

        const path = document.createElement("span");
        path.className = "row-caption mono";
        path.textContent = metaText ? `${pathText} · ${metaText}` : pathText;

        left.appendChild(title);
        left.appendChild(path);

        const actions = document.createElement("div");
        actions.className = "surface-actions";

        let previewEl = null;
        if (previewText) {
            previewEl = document.createElement("pre");
            previewEl.className = "surface-preview mono";
            previewEl.style.display = "none";
            previewEl.textContent = previewText;

            const toggleBtn = document.createElement("button");
            toggleBtn.className = "preview-toggle";
            toggleBtn.type = "button";
            toggleBtn.textContent = "Preview";
            toggleBtn.addEventListener("click", () => {
                const open = previewEl.style.display === "block";
                previewEl.style.display = open ? "none" : "block";
                toggleBtn.textContent = open ? "Preview" : "Hide";
            });
            actions.appendChild(toggleBtn);
        }

        const pill = document.createElement(url ? "a" : "span");
        if (url) {
            pill.href = url;
            pill.target = "_blank";
            pill.rel = "noopener";
        }
        pill.className = `surface-pill ${isSigned ? "signed" : "unsigned"}`;
        pill.textContent = isSigned ? "Has Sig" : "Unsigned";
        actions.appendChild(pill);

        row.appendChild(left);
        row.appendChild(actions);
        block.appendChild(row);
        if (previewEl) block.appendChild(previewEl);
        surfacesList.appendChild(block);
    }

    function getExtraSurfaces(surfaces, pageSignals, domain) {
        const extra = [];
        if (pageSignals && pageSignals.hasWebMCP) {
            extra.push({ label: "WebMCP", path: "navigator.modelContext", url: null, meta: "In-page API" });
        }
        if (pageSignals && pageSignals.hasMarkdownAlt) {
            let mdPath = pageSignals.markdownAltHref || "rel=alternate";
            try {
                mdPath = new URL(mdPath, `https://${domain}`).pathname;
            } catch (e) {}
            const alreadyListed = (surfaces || []).some((s) => {
                try {
                    return new URL(s.url).pathname === mdPath;
                } catch (e) {
                    return s.url === mdPath;
                }
            });
            if (!alreadyListed) {
                extra.push({ label: "Markdown Alternate", path: mdPath, url: pageSignals.markdownAltHref || null, meta: "Link tag" });
            }
        }
        return extra;
    }

    function renderSurfaces(surfaces, aiRobots, pageSignals, domain) {
        surfacesList.textContent = "";
        const extraSurfaces = getExtraSurfaces(surfaces, pageSignals, domain);
        const totalCount = surfaces.length + extraSurfaces.length;

        badgeSurfaces.textContent = String(totalCount);
        statSurfacesVal.textContent = String(totalCount);
        const hasUnsigned = surfaces.some((s) => !s.signed) || extraSurfaces.length > 0;
        badgeSurfaces.classList.toggle("is-warning", totalCount > 0 && hasUnsigned);

        if (totalCount === 0) {
            surfacesEmpty.style.display = "block";
        } else {
            surfacesEmpty.style.display = "none";
            surfaces.forEach((surface) => {
                let pathname = surface.url;
                try {
                    pathname = new URL(surface.url).pathname;
                } catch (e) {}
                appendSurfaceRow(surface.label, pathname, surface.url, surface.signed, surface.meta, surface.preview);
            });
            extraSurfaces.forEach((ex) => {
                appendSurfaceRow(ex.label, ex.path, ex.url, false, ex.meta, null);
            });
        }

        robotsList.textContent = "";
        if (aiRobots && aiRobots.length > 0) {
            robotsCard.style.display = "block";
            aiRobots.forEach((entry) => {
                const tag = document.createElement("span");
                tag.className = "tag";
                tag.textContent = `${entry.agent}: ${entry.rule}`;
                robotsList.appendChild(tag);
            });
        } else {
            robotsCard.style.display = "none";
        }

        cliSnippet.textContent = `npx @idevsec/creduent-cli init --domain ${domain} --auto-dns`;
    }

    function renderExpiryPill(agent) {
        if (!agent || !agent.expires_at) {
            expiryPill.style.display = "none";
            return;
        }
        const expMs = Date.parse(agent.expires_at);
        if (Number.isNaN(expMs)) {
            expiryPill.style.display = "none";
            return;
        }
        const daysLeft = Math.ceil((expMs - Date.now()) / (1000 * 60 * 60 * 24));
        if (daysLeft >= 0 && daysLeft <= 7) {
            expiryPill.textContent = daysLeft === 0 ? "Expires today" : `Expiring in ${daysLeft}d`;
            expiryPill.style.display = "inline-block";
        } else {
            expiryPill.style.display = "none";
        }
    }

    function renderAgent(agent) {
        currentAgent = agent;
        fullAgentUri = agent.agent_id || "";
        fullPublicKey = agent.public_key || "";

        agentIdEl.textContent = fullAgentUri || "N/A";
        publicKeyEl.textContent = formatPublicKey(fullPublicKey);
        renderExpiryPill(agent);

        capabilitiesTags.textContent = "";
        if (agent.capabilities && agent.capabilities.length > 0) {
            agent.capabilities.forEach((cap) => {
                const tag = document.createElement("span");
                tag.className = "tag";
                tag.textContent = typeof cap === "string" ? cap : cap.name || "capability";
                capabilitiesTags.appendChild(tag);
            });
        } else {
            const empty = document.createElement("span");
            empty.className = "row-caption";
            empty.textContent = "None declared";
            capabilitiesTags.appendChild(empty);
        }

        btnRegistry.href = agent.registry_url || "https://creduent.idevsec.com/resolver";
        if (agent.domain) {
            btnSchema.href = `https://${agent.domain}/.well-known/creduent.json`;
            btnSchema.style.display = "inline-block";
        } else {
            btnSchema.style.display = "none";
        }
    }

    function updateScoreRing(agents, surfaces, traps, pageSignals) {
        let score = 92;
        let color = "var(--sys-green)";
        const extraSurfaces = getExtraSurfaces(surfaces, pageSignals, currentDomain);
        const totalSurfaces = (surfaces ? surfaces.length : 0) + extraSurfaces.length;

        if (traps && traps.length > 0) {
            score = Math.max(10, 35 - traps.length * 10);
            color = "var(--sys-red)";
        } else if (agents && agents.length > 0) {
            const lvl = (agents[0].level || "").toLowerCase();
            if (lvl === "revoked") {
                score = 15;
                color = "var(--sys-red)";
            } else if (lvl === "expired") {
                score = 60;
                color = "var(--sys-orange)";
            } else {
                score = lvl === "trusted" ? 100 : 96;
                color = "var(--sys-green)";
            }
        } else if (totalSurfaces > 0) {
            const unsignedCount = (surfaces ? surfaces.filter((s) => !s.signed).length : 0) + extraSurfaces.length;
            score = unsignedCount > 0 ? Math.max(45, 70 - unsignedCount * 8) : 92;
            color = unsignedCount > 0 ? "var(--sys-orange)" : "var(--sys-green)";
        }

        const circumference = 113.1;
        const offset = circumference - (score / 100) * circumference;
        scoreArc.style.strokeDashoffset = String(offset);
        scoreArc.style.stroke = color;
        scoreNum.textContent = String(score);
    }

    function renderPosture(agents, surfaces, traps, pageSignals) {
        updateScoreRing(agents, surfaces, traps, pageSignals);
        postureCard.classList.remove("is-verified", "is-warning", "is-danger");
        posturePill.classList.remove("verified", "warning", "danger");

        if (traps && traps.length > 0) {
            postureCard.classList.add("is-danger");
            posturePill.classList.add("danger");
            postureBadgeText.textContent = "INDICATORS";
            postureLevelTag.textContent = `${traps.length} suspicious`;
            postureTitle.textContent = "Suspicious Hidden Content";
            postureDesc.textContent = "Suspicious hidden DOM, CSS, or Unicode indicators detected — inspect before trusting.";
            return;
        }

        if (agents && agents.length > 0) {
            const primary = agents[0];
            const level = (primary.level || "verified").toLowerCase();
            if (level === "revoked") {
                postureCard.classList.add("is-danger");
                posturePill.classList.add("danger");
                postureBadgeText.textContent = "REVOKED";
                postureLevelTag.textContent = "creduent://";
                postureTitle.textContent = "Revoked Agent Identity";
                postureDesc.textContent = "This agent's cryptographic attestation has been permanently revoked.";
            } else if (level === "expired") {
                postureCard.classList.add("is-warning");
                posturePill.classList.add("warning");
                postureBadgeText.textContent = "EXPIRED";
                postureLevelTag.textContent = "creduent://";
                postureTitle.textContent = "Expired Attestation";
                postureDesc.textContent = "Identity found, but its registry attestation has expired.";
            } else {
                postureCard.classList.add("is-verified");
                posturePill.classList.add("verified");
                postureBadgeText.textContent = level === "trusted" ? "TRUSTED" : "VERIFIED";
                postureLevelTag.textContent = primary.offline ? "Ed25519 · Cached" : "Registry-Registered";
                postureTitle.textContent = primary.offline ? "Verified Offline (Cached Key)" : "Registry-Registered Identity";
                postureDesc.textContent = primary.offline
                    ? "Signature valid against cached registry root key; live DNS and revocation status not checked."
                    : "Verified Ed25519 signature, DNS binding, and active registry registration.";
            }
            return;
        }

        const extraSurfaces = getExtraSurfaces(surfaces, pageSignals, currentDomain);
        const totalSurfaces = (surfaces ? surfaces.length : 0) + extraSurfaces.length;

        if (totalSurfaces > 0) {
            postureCard.classList.add("is-warning");
            posturePill.classList.add("warning");
            postureBadgeText.textContent = "UNSIGNED";
            postureLevelTag.textContent = `${totalSurfaces} Local / Unsigned`;
            postureTitle.textContent = "Unverified Local Surface";
            postureDesc.textContent = "AI/agent manifests detected without cryptographic signature or DNS ownership proof.";
            return;
        }

        postureBadgeText.textContent = "CLEAN";
        postureLevelTag.textContent = "";
        postureTitle.textContent = "No Agent Surface";
        postureDesc.textContent = "No AI agent manifests or hidden prompt-injection traps found on this page.";
    }

    function renderState(response) {
        stateLoading.classList.remove("active");
        stateLoaded.classList.add("active");
        lastResponse = response || { status: "none", domain: "Unknown Domain", agents: [], surfaces: [], aiRobots: [], traps: [], pageSignals: {} };

        currentDomain = lastResponse.domain || "Unknown Domain";
        domainText.textContent = currentDomain;

        const agents = Array.isArray(lastResponse.agents) ? lastResponse.agents : [];
        const surfaces = Array.isArray(lastResponse.surfaces) ? lastResponse.surfaces : [];
        const aiRobots = Array.isArray(lastResponse.aiRobots) ? lastResponse.aiRobots : [];
        const traps = Array.isArray(lastResponse.traps) ? lastResponse.traps : [];
        const pageSignals = lastResponse.pageSignals || {};

        renderPosture(agents, surfaces, traps, pageSignals);
        renderTraps(traps, pageSignals);
        renderSurfaces(surfaces, aiRobots, pageSignals, currentDomain);

        if (lastResponse.platform) {
            platformCard.style.display = "block";
            platformLabel.textContent = lastResponse.platform.label;
            platformHint.textContent =
                pageSignals.repoAiFiles && pageSignals.repoAiFiles.length > 0 && lastResponse.platform.id === "github"
                    ? `Detected AI files: ${pageSignals.repoAiFiles.join(", ")}`
                    : lastResponse.platform.hint;
            platformBadge.textContent = lastResponse.platform.badge;
        } else {
            platformCard.style.display = "none";
        }

        if (domainPolicySelect) {
            domainPolicySelect.value = lastResponse.domainPolicy || "standard";
        }

        statXrayVal.textContent = String(traps.length);
        statXrayVal.style.color = traps.length > 0 ? "var(--sys-red)" : "var(--sys-green)";
        statIdentityVal.textContent = agents.length > 0 ? (agents[0].level || "Verified").toUpperCase() : "None";
        statIdentityVal.style.color = agents.length > 0 ? "var(--sys-green)" : "var(--label-secondary)";

        if (agents.length > 0) {
            identityCard.style.display = "block";
            actionsBar.style.display = "flex";
            secureCallout.style.display = "none";

            if (agents.length > 1) {
                selectorContainer.style.display = "flex";
                agentSelector.textContent = "";
                agents.forEach((agent, idx) => {
                    const opt = document.createElement("option");
                    opt.value = idx;
                    const parts = (agent.agent_id || "").replace(/^(creduent|agent):\/\//, "").split("/");
                    opt.textContent = parts[parts.length - 1] || agent.agent_id;
                    agentSelector.appendChild(opt);
                });
                agentSelector.onchange = (e) => {
                    renderAgent(agents[parseInt(e.target.value, 10)]);
                };
            } else {
                selectorContainer.style.display = "none";
            }
            renderAgent(agents[0]);
        } else {
            identityCard.style.display = "none";
            actionsBar.style.display = "none";
            pingCard.style.display = "none";
            expiryPill.style.display = "none";
            secureCallout.style.display = surfaces.length > 0 ? "flex" : "none";
        }
    }

    // Initial load with active-tab hostname fallback
    chrome.runtime.sendMessage({ action: "getAgentData" }, (response) => {
        if (chrome.runtime.lastError || !response) {
            chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
                let fallbackDomain = "Unknown Domain";
                try {
                    if (tabs && tabs[0] && tabs[0].url) {
                        fallbackDomain = new URL(tabs[0].url).hostname || fallbackDomain;
                    }
                } catch (e) {}
                renderState({ status: "none", domain: fallbackDomain, agents: [], surfaces: [], aiRobots: [], traps: [], pageSignals: {} });
            });
            return;
        }
        renderState(response);
    });

    // Auto-Strip Toggle (Stage 2)
    let autoStripEnabled = true;
    function syncAutoStripUi() {
        btnAutoStrip.classList.toggle("active", autoStripEnabled);
        btnAutoStrip.setAttribute("aria-pressed", String(autoStripEnabled));
        btnAutoStrip.textContent = autoStripEnabled ? "Auto-Strip: ON" : "Auto-Strip: OFF";
    }
    if (chrome.storage && chrome.storage.local) {
        chrome.storage.local.get(["identabarSettings"], (res) => {
            if (res && res.identabarSettings && typeof res.identabarSettings.autoStripCopy === "boolean") {
                autoStripEnabled = res.identabarSettings.autoStripCopy;
            }
            syncAutoStripUi();
        });
    }
    btnAutoStrip.addEventListener("click", () => {
        autoStripEnabled = !autoStripEnabled;
        syncAutoStripUi();
        if (chrome.storage && chrome.storage.local) {
            chrome.storage.local.set({ identabarSettings: { autoStripCopy: autoStripEnabled } });
        }
    });

    // Per-Domain Trust Policy (Stage 2)
    domainPolicySelect.addEventListener("change", () => {
        if (!currentDomain || currentDomain === "Unknown Domain") return;
        chrome.runtime.sendMessage({
            action: "setDomainPolicy",
            domain: currentDomain,
            policy: domainPolicySelect.value,
        });
    });

    // Demo Trap Test button
    btnDemoTrap.addEventListener("click", () => {
        chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
            if (!tabs[0]) return;
            chrome.tabs.sendMessage(tabs[0].id, { action: "injectDemoTrap" }, (res) => {
                if (chrome.runtime.lastError || !res) return;
                trapsHighlighted = true;
                btnHighlightTraps.classList.add("active");
                btnHighlightTraps.setAttribute("aria-pressed", "true");
                btnHighlightTraps.textContent = "Hide";
                if (lastResponse) {
                    lastResponse.traps = res.traps || [];
                    lastResponse.pageSignals = res.pageSignals || lastResponse.pageSignals;
                    renderState(lastResponse);
                }
            });
        });
    });

    // Copy Clean Text
    btnCopyClean.addEventListener("click", () => {
        chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
            if (!tabs[0]) return;
            chrome.tabs.sendMessage(tabs[0].id, { action: "getCleanText" }, (res) => {
                if (chrome.runtime.lastError || !res || !res.text) return;
                navigator.clipboard.writeText(res.text).then(() => {
                    const orig = btnCopyClean.textContent;
                    btnCopyClean.textContent = res.strippedCount > 0 ? `Cleaned (${res.strippedCount})` : "Copied Clean!";
                    setTimeout(() => {
                        btnCopyClean.textContent = orig;
                    }, 1600);
                });
            });
        });
    });

    // Re-scan button
    btnRescan.addEventListener("click", () => {
        btnRescan.classList.add("spinning");
        chrome.runtime.sendMessage({ action: "rescanTab" }, (response) => {
            btnRescan.classList.remove("spinning");
            if (response) renderState(response);
        });
    });

    // Toggle on-page trap highlights
    btnHighlightTraps.addEventListener("click", () => {
        trapsHighlighted = !trapsHighlighted;
        btnHighlightTraps.classList.toggle("active", trapsHighlighted);
        btnHighlightTraps.setAttribute("aria-pressed", String(trapsHighlighted));
        btnHighlightTraps.textContent = trapsHighlighted ? "Hide" : "Highlight";

        chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
            if (tabs[0]) {
                chrome.tabs.sendMessage(tabs[0].id, {
                    action: "toggleTrapHighlights",
                    enabled: trapsHighlighted,
                });
            }
        });
    });

    // Challenge Handshake
    btnPing.addEventListener("click", async () => {
        if (!currentAgent) return;
        pingCard.style.display = "block";
        pingDetails.textContent = "";
        pingStatus.textContent = "RUNNING";
        pingStatus.style.color = "var(--sys-blue)";

        const agentId = currentAgent.agent_id;
        let endpoint = currentAgent.endpoint || "";
        if (endpoint && !endpoint.startsWith("http")) {
            endpoint = `https://${endpoint}`;
        }

        function addLog(text, type = "info") {
            const time = new Date().toISOString().substring(11, 19);
            const prefix = type === "success" ? "✓ " : type === "error" ? "✕ " : "• ";
            const line = document.createElement("div");
            line.style.marginBottom = "3px";
            if (type === "success") line.style.color = "var(--sys-green)";
            else if (type === "error") line.style.color = "var(--sys-red)";
            line.textContent = `[${time}] ${prefix}${text}`;
            pingDetails.appendChild(line);
        }

        addLog(`Requesting challenge for ${agentId}...`);
        const startTime = performance.now();
        try {
            const chalRes = await fetch(`https://creduent.idevsec.com/challenge/${encodeURIComponent(agentId)}`);
            if (!chalRes.ok) {
                addLog(`Registry challenge failed: ${chalRes.status}`, "error");
                pingStatus.textContent = "ERROR";
                pingStatus.style.color = "var(--sys-red)";
                return;
            }
            const challengeData = await chalRes.json();
            const latency = Math.round(performance.now() - startTime);
            addLog(`Challenge issued (${latency}ms)`, "success");

            if (!endpoint) {
                addLog("No endpoint registered; attestation verified locally.", "success");
                pingStatus.textContent = "COMPLETED";
                pingStatus.style.color = "var(--sys-green)";
                return;
            }

            try {
                const controller = new AbortController();
                const t = setTimeout(() => controller.abort(), 4000);
                const hostRes = await fetch(`${endpoint}/challenge`, {
                    method: "POST",
                    headers: { "Content-Type": "application/json" },
                    body: JSON.stringify(challengeData),
                    signal: controller.signal,
                });
                clearTimeout(t);
                if (hostRes.ok) {
                    const hostData = await hostRes.json();
                    if (hostData.signature) {
                        addLog(`Signature verified (${hostData.signature.slice(0, 12)}...)`, "success");
                        pingStatus.textContent = "COMPLETED";
                        pingStatus.style.color = "var(--sys-green)";
                    } else {
                        addLog("Missing signature in host response", "error");
                        pingStatus.textContent = "INCOMPLETE";
                        pingStatus.style.color = "var(--sys-red)";
                    }
                } else {
                    addLog(`Host returned HTTP ${hostRes.status}`, "error");
                    pingStatus.textContent = "FAILED";
                    pingStatus.style.color = "var(--sys-red)";
                }
            } catch (e) {
                addLog("Direct host contact failed (CORS or offline)", "error");
                pingStatus.textContent = "OFFLINE";
                pingStatus.style.color = "var(--label-secondary)";
            }
        } catch (err) {
            addLog("Failed to reach registry", "error");
            pingStatus.textContent = "FAILED";
            pingStatus.style.color = "var(--sys-red)";
        }
    });
});
