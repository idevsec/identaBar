// background.js - Multi-Protocol Agent & Prompt-Injection Scanner (IdentaBar v2.0.0)
if (typeof importScripts === "function") {
    importScripts("../lib/browser-compat.js", "../shared/verification.js");
}

const CACHE_TTL_MS = 5 * 60 * 1000;
const AI_CRAWLERS = ["GPTBot", "ClaudeBot", "PerplexityBot", "OAI-SearchBot", "Google-Extended"];

const resolutionCache = new Map();
const tabTrapsCache = new Map();
const tabSignalsCache = new Map();
let domainPolicies = {};
let offlineAttestations = {};
let cachedRegistryRootKey = null;

if (typeof chrome !== "undefined" && chrome.storage && chrome.storage.local) {
    chrome.storage.local.get(["identabarPolicies", "identabarRegistryRootKey", "identabarOfflineAttestations"], (res) => {
        if (res && res.identabarPolicies && typeof res.identabarPolicies === "object") {
            domainPolicies = res.identabarPolicies;
        }
        if (res && res.identabarRegistryRootKey) {
            cachedRegistryRootKey = res.identabarRegistryRootKey;
            if (typeof CreduentVerification !== "undefined" && CreduentVerification.setRegistryPublicKey) {
                CreduentVerification.setRegistryPublicKey(cachedRegistryRootKey, "https://creduent.idevsec.com");
            }
        }
        if (res && res.identabarOfflineAttestations && typeof res.identabarOfflineAttestations === "object") {
            offlineAttestations = res.identabarOfflineAttestations;
        }
    });
}

function getCachedDomain(domain) {
    const entry = resolutionCache.get(domain);
    if (!entry) return null;
    if (Date.now() - entry.timestamp > CACHE_TTL_MS) {
        resolutionCache.delete(domain);
        return null;
    }
    return entry.data;
}

function detectPlatformContext(url) {
    try {
        const u = new URL(url);
        const host = u.hostname.replace(/^www\./, "").toLowerCase();
        const parts = u.pathname.split("/").filter(Boolean);

        if (host === "github.com" && parts.length >= 2) {
            return { id: "github", badge: "GitHub Repo", label: `${parts[0]}/${parts[1]}`, hint: "Inspecting repo for hidden prompt traps & agent manifests" };
        }
        if (host === "huggingface.co" && parts.length >= 1) {
            return { id: "huggingface", badge: "Hugging Face", label: parts.slice(0, 2).join("/"), hint: "Checking model/space card for indirect prompt traps" };
        }
        if (host === "npmjs.com" && parts[0] === "package" && parts[1]) {
            return { id: "npm", badge: "npm Package", label: parts.slice(1, 3).join("/"), hint: "Monitoring package README & install commands" };
        }
        if (["chatgpt.com", "chat.openai.com", "claude.ai", "perplexity.ai", "gemini.google.com"].includes(host)) {
            return { id: "ai_chat", badge: "AI Workspace", label: host, hint: "Copy & Paste Guard armed — protecting your prompt context" };
        }
        if (["mcp.so", "smithery.ai", "glama.ai", "cursor.directory", "skills.sh"].includes(host) || host.includes("clawhub")) {
            return { id: "ai_directory", badge: "MCP / Skill Hub", label: host, hint: "Inspecting community skills & MCP configs for hidden injections" };
        }
        if (host === "arxiv.org" || host === "ar5iv.labs.arxiv.org") {
            return { id: "research", badge: "Paper X-Ray", label: host, hint: "Scanning paper HTML for hidden reviewer/agent prompt traps" };
        }
        if (host === "localhost" || host === "127.0.0.1") {
            return { id: "local_dev", badge: "Local Dev", label: u.host, hint: "Scanning local server for creduent.json, A2A, MCP & llms.txt" };
        }
    } catch (e) {}
    return null;
}

function notifyTabHud(tabId, domain) {
    try {
        const payload = buildResponsePayload(tabId, domain);
        chrome.tabs.sendMessage(tabId, { action: "updateHud", data: payload }, () => {
            if (chrome.runtime.lastError) {
                // Content script may not be ready on restricted pages
            }
        });
    } catch (e) {}
}

function setCachedDomain(domain, data) {
    resolutionCache.set(domain, { data, timestamp: Date.now() });
}

async function fetchWithTimeout(url, timeoutMs = 2500) {
    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), timeoutMs);
    try {
        const response = await fetch(url, { signal: controller.signal });
        clearTimeout(timeoutId);
        return response;
    } catch (e) {
        clearTimeout(timeoutId);
        throw e;
    }
}

function parseRobotsAiDirectives(text) {
    if (!text) return [];
    const results = [];
    const lines = text.split(/\r?\n/);
    let currentAgents = [];
    const rulesByAgent = new Map();

    for (const rawLine of lines) {
        const line = rawLine.split("#")[0].trim();
        if (!line) {
            currentAgents = [];
            continue;
        }
        const colonIdx = line.indexOf(":");
        if (colonIdx === -1) continue;
        const key = line.slice(0, colonIdx).trim().toLowerCase();
        const val = line.slice(colonIdx + 1).trim();

        if (key === "user-agent") {
            currentAgents.push(val);
        } else if ((key === "disallow" || key === "allow") && currentAgents.length > 0) {
            for (const ua of currentAgents) {
                const matched = AI_CRAWLERS.find((bot) => bot.toLowerCase() === ua.toLowerCase());
                if (matched && !rulesByAgent.has(matched)) {
                    const isDisallowAll = key === "disallow" && (val === "/" || val === "/*");
                    const isAllow = key === "allow" || (key === "disallow" && val === "");
                    if (isDisallowAll || isAllow) {
                        rulesByAgent.set(matched, isDisallowAll ? "Disallow" : "Allow");
                    }
                }
            }
        }
    }

    for (const [agent, rule] of rulesByAgent.entries()) {
        results.push({ agent, rule });
    }
    return results;
}

async function scanAgentSurfaces(origin) {
    const surfaces = [];
    let aiRobots = [];

    const checks = [
        { id: "creduent", label: "Creduent", url: `${origin}/.well-known/creduent.json`, expectJson: true },
        { id: "a2a", label: "A2A Agent Card", url: `${origin}/.well-known/agent-card.json`, expectJson: true },
        { id: "mcp", label: "MCP", url: `${origin}/.well-known/mcp.json`, expectJson: true },
        { id: "ai_plugin", label: "AI Plugin", url: `${origin}/.well-known/ai-plugin.json`, expectJson: true },
        { id: "llms_txt", label: "llms.txt", url: `${origin}/llms.txt`, expectJson: false },
        { id: "llms_full_txt", label: "llms-full.txt", url: `${origin}/llms-full.txt`, expectJson: false },
        { id: "robots_txt", label: "robots.txt", url: `${origin}/robots.txt`, isRobots: true },
    ];

    await Promise.all(
        checks.map(async (item) => {
            try {
                const res = await fetchWithTimeout(item.url, 2500);
                if (!res.ok) return;
                const ct = (res.headers.get("content-type") || "").toLowerCase();

                if (item.isRobots) {
                    if (ct.includes("html")) return;
                    const text = await res.text();
                    aiRobots = parseRobotsAiDirectives(text);
                    return;
                }

                if (item.expectJson) {
                    if (!ct.includes("json") && !ct.includes("text/plain")) return;
                    const data = await res.json();
                    if (!data || typeof data !== "object") return;
                    const hasSignature = Boolean(data.signature || (data.identity && data.signature));
                    const preview = JSON.stringify(data, null, 2).slice(0, 520);
                    surfaces.push({
                        id: item.id,
                        label: item.label,
                        url: item.url,
                        signed: hasSignature,
                        meta: data.name || data.agent_id || `${Object.keys(data).length} keys`,
                        preview,
                    });
                } else {
                    if (ct.includes("html")) return;
                    const text = await res.text();
                    if (text && text.trim().length > 10 && !text.trim().startsWith("<!")) {
                        const lineCount = text.split(/\r?\n/).length;
                        const kb = (text.length / 1024).toFixed(1);
                        surfaces.push({
                            id: item.id,
                            label: item.label,
                            url: item.url,
                            signed: false,
                            meta: `${lineCount} lines · ${kb} KB`,
                            preview: text.trim().slice(0, 520),
                        });
                    }
                }
            } catch (e) {
                // Ignore unreachable or non-existent well-known paths
            }
        })
    );

    return { surfaces, aiRobots };
}

async function checkDomainAgent(tabId, url) {
    try {
        const parsedUrl = new URL(url);
        const domain = parsedUrl.hostname;
        const origin = parsedUrl.origin;
        const isLocal = domain === "localhost" || domain === "127.0.0.1";
        const rootDomain = domain.replace(/^www\./, "");

        if (!domain) {
            return;
        }

        const cachedData = getCachedDomain(domain);
        if (cachedData) {
            updateBadge(tabId, cachedData);
            return;
        }

        chrome.action.setBadgeText({ tabId, text: "..." });
        chrome.action.setBadgeBackgroundColor({ tabId, color: "#8E8E93" });

        let agentData = null;

        async function tryFetchAgentJson(host) {
            try {
                let response = await fetchWithTimeout(`https://${host}/.well-known/creduent.json`, 3000);
                if (!response.ok && response.status === 404) {
                    response = await fetchWithTimeout(`https://${host}/.well-known/agent.json`, 3000);
                }

                if (response.ok) {
                    const agentJson = await response.json();
                    if (agentJson && agentJson.agent_id) {
                        const singleAttest = await fetchRegistryAttestation(agentJson.agent_id, domain);
                        if (singleAttest) {
                            return {
                                status: "found",
                                agents: [singleAttest],
                                domain: domain,
                            };
                        }
                    }
                }
            } catch (e) {
                console.log(`[IdentaBar] Direct fetch failed for ${host}:`, e);
            }
            return null;
        }

        async function tryQueryRegistry(queryHost) {
            try {
                const response = await fetchWithTimeout(
                    `https://creduent.idevsec.com/agents?query=${encodeURIComponent(queryHost)}`,
                    5000
                );

                if (response.ok) {
                    const matchingAgents = await response.json();
                    if (Array.isArray(matchingAgents) && matchingAgents.length > 0) {
                        const attestationPromises = matchingAgents.map((agent) =>
                            fetchRegistryAttestation(agent.agent_id, domain)
                        );
                        const resolvedAttestations = await Promise.all(attestationPromises);
                        const validAttestations = resolvedAttestations.filter((a) => a !== null);
                        if (validAttestations.length > 0) {
                            return {
                                status: "found",
                                agents: validAttestations,
                                domain: domain,
                            };
                        }
                    }
                }
            } catch (e) {
                console.log(`[IdentaBar] Registry query failed for domain ${queryHost}:`, e);
            }
            return null;
        }

        // Run Creduent resolution and Multi-Protocol surface discovery in parallel
        const [directAgent, surfaceScan] = await Promise.all([
            isLocal ? Promise.resolve(null) : tryFetchAgentJson(domain),
            scanAgentSurfaces(origin),
        ]);
        agentData = directAgent;

        if (!agentData && domain.startsWith("www.")) {
            agentData = await tryFetchAgentJson(rootDomain);
        }

        if (!agentData && !isLocal) {
            agentData = await tryQueryRegistry(domain);
        }

        if (!agentData && !isLocal && domain.startsWith("www.")) {
            agentData = await tryQueryRegistry(rootDomain);
        }

        if (!agentData) {
            agentData = { status: "none", domain, agents: [] };
        }

        agentData.surfaces = surfaceScan.surfaces;
        agentData.aiRobots = surfaceScan.aiRobots;
        agentData.platform = detectPlatformContext(url);
        setCachedDomain(domain, agentData);
        updateBadge(tabId, agentData);
        notifyTabHud(tabId, domain);
    } catch (e) {
        console.error("[IdentaBar] Error checking domain:", e);
        chrome.action.setBadgeText({ tabId, text: "" });
    }
}

async function fetchRegistryAttestation(agentId, domain) {
    try {
        let cleanAgentId = agentId;
        if (agentId.startsWith("creduent:/") && !agentId.startsWith("creduent://")) {
            cleanAgentId = "creduent://" + agentId.slice(10);
        } else if (agentId.startsWith("agent:/") && !agentId.startsWith("agent://")) {
            cleanAgentId = "agent://" + agentId.slice(7);
        }

        let validation = await CreduentVerification.fetchAndVerifyRegistryAttestation(
            cleanAgentId,
            "https://creduent.idevsec.com"
        );

        // Persist root public key & valid attestations for Offline Verification Mode
        const liveKey = CreduentVerification.getRegistryPublicKey && CreduentVerification.getRegistryPublicKey("https://creduent.idevsec.com");
        if (liveKey && liveKey !== cachedRegistryRootKey) {
            cachedRegistryRootKey = liveKey;
            if (chrome.storage && chrome.storage.local) {
                chrome.storage.local.set({ identabarRegistryRootKey: liveKey });
            }
        }
        if (validation.status === "revoked") {
            delete offlineAttestations[cleanAgentId];
            if (chrome.storage && chrome.storage.local) {
                chrome.storage.local.set({ identabarOfflineAttestations: offlineAttestations });
            }
        } else if (validation.isValid && validation.attestation) {
            offlineAttestations[cleanAgentId] = validation.attestation;
            if (chrome.storage && chrome.storage.local) {
                chrome.storage.local.set({ identabarOfflineAttestations: offlineAttestations });
            }
        } else if (!validation.attestation && offlineAttestations[cleanAgentId] && cachedRegistryRootKey) {
            validation = await CreduentVerification.verifyAttestationOffline(
                offlineAttestations[cleanAgentId],
                cachedRegistryRootKey
            );
        }

        if (validation.status === "revoked") {
            return {
                status: "found",
                level: "revoked",
                signature_verified: false,
                expired: false,
                agent_id: cleanAgentId,
                public_key: "",
                capabilities: [],
                owner: "Revoked",
                domain: domain,
                registry_url: `https://creduent.idevsec.com/resolver?uri=${encodeURIComponent(cleanAgentId)}`,
            };
        }

        if (validation.attestation) {
            const attestation = validation.attestation;
            return {
                status: "found",
                level: validation.status,
                offline: Boolean(validation.offline),
                signature_verified: validation.status === "trusted" || validation.status === "verified",
                expired: validation.status === "expired",
                agent_id: attestation.agent_id || cleanAgentId,
                public_key: attestation.public_key || "",
                capabilities: attestation.capabilities || [],
                owner: attestation.owner || "Unknown",
                endpoint: attestation.endpoint || "",
                expires_at: attestation.expires_at || "",
                domain: domain,
                registry_url: `https://creduent.idevsec.com/resolver?uri=${encodeURIComponent(cleanAgentId)}`,
            };
        }
    } catch (e) {
        console.error(`[IdentaBar] Error fetching attestation for ${agentId}:`, e);
    }
    return null;
}

function updateBadge(tabId, data) {
    const traps = tabTrapsCache.get(tabId) || [];
    const signals = tabSignalsCache.get(tabId) || {};
    const surfaces = (data && data.surfaces) || [];
    const agents = (data && data.agents) || [];

    if (traps.length > 0 || signals.clipboardFlagged) {
        chrome.action.setBadgeText({ tabId, text: "!" });
        chrome.action.setBadgeBackgroundColor({ tabId, color: "#FF3B30" });
        return;
    }

    if (agents.length > 0) {
        const levels = agents.map((a) => (a.level || "").toLowerCase());
        let badgeText = "?";
        let badgeColor = "#8E8E93";

        if (levels.includes("revoked")) {
            badgeText = "✕";
            badgeColor = "#FF3B30";
        } else if (levels.includes("expired")) {
            badgeText = "!";
            badgeColor = "#FF9F0A";
        } else if (levels.includes("trusted")) {
            badgeText = "★";
            badgeColor = "#34C759";
        } else if (levels.includes("verified")) {
            badgeText = "✓";
            badgeColor = "#34C759";
        }

        chrome.action.setBadgeText({ tabId, text: badgeText });
        chrome.action.setBadgeBackgroundColor({ tabId, color: badgeColor });
        return;
    }

    if (surfaces.length > 0 || signals.hasWebMCP || signals.hasMarkdownAlt) {
        chrome.action.setBadgeText({ tabId, text: "!" });
        chrome.action.setBadgeBackgroundColor({ tabId, color: "#FF9F0A" });
        return;
    }

    chrome.action.setBadgeText({ tabId, text: "" });
}

chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
    if (tab.url && tab.url.startsWith("http")) {
        if (changeInfo.url) {
            tabTrapsCache.delete(tabId);
            tabSignalsCache.delete(tabId);
        }
        if (changeInfo.url || changeInfo.status === "complete") {
            checkDomainAgent(tabId, tab.url);
        }
    }
});

chrome.tabs.onActivated.addListener((activeInfo) => {
    chrome.tabs.get(activeInfo.tabId, (tab) => {
        if (chrome.runtime.lastError) return;
        if (tab && tab.url && tab.url.startsWith("http")) {
            checkDomainAgent(activeInfo.tabId, tab.url);
        }
    });
});

chrome.tabs.onRemoved.addListener((tabId) => {
    tabTrapsCache.delete(tabId);
    tabSignalsCache.delete(tabId);
});

function buildResponsePayload(tabId, domain, tabUrl) {
    const base = getCachedDomain(domain) || { status: "none", domain, agents: [], surfaces: [], aiRobots: [] };
    return {
        ...base,
        domainPolicy: domainPolicies[domain] || "standard",
        platform: tabUrl ? detectPlatformContext(tabUrl) : base.platform || null,
        traps: tabTrapsCache.get(tabId) || [],
        pageSignals: tabSignalsCache.get(tabId) || {},
    };
}

chrome.runtime.onMessage.addListener((request, sender, sendResponse) => {
    if (request.action === "getAgentData") {
        const handleTab = (tab) => {
            if (!tab || !tab.url || !tab.url.startsWith("http")) {
                sendResponse({ status: "none", domain: "unknown", agents: [], surfaces: [], aiRobots: [], traps: [], pageSignals: {} });
                return;
            }
            const domain = new URL(tab.url).hostname;
            if (getCachedDomain(domain)) {
                sendResponse(buildResponsePayload(tab.id, domain, tab.url));
            } else {
                checkDomainAgent(tab.id, tab.url).then(() => {
                    sendResponse(buildResponsePayload(tab.id, domain, tab.url));
                });
            }
        };

        if (request.tabId) {
            chrome.tabs.get(request.tabId, (tab) => {
                if (chrome.runtime.lastError) {
                    sendResponse({ status: "none", domain: "unknown", agents: [], surfaces: [], aiRobots: [], traps: [], pageSignals: {} });
                    return;
                }
                handleTab(tab);
            });
        } else {
            chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
                handleTab(tabs[0]);
            });
        }
        return true;
    }

    if (request.action === "rescanTab") {
        chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
            const tab = tabs[0];
            if (!tab || !tab.url || !tab.url.startsWith("http")) {
                sendResponse({ status: "none", domain: "unknown", agents: [], surfaces: [], aiRobots: [], traps: [], pageSignals: {} });
                return;
            }
            const domain = new URL(tab.url).hostname;
            resolutionCache.delete(domain);
            chrome.tabs.sendMessage(tab.id, { action: "rescanDom" }, () => {
                if (chrome.runtime.lastError) {
                    // Content script may not be injected on restricted pages
                }
                checkDomainAgent(tab.id, tab.url).then(() => {
                    sendResponse(buildResponsePayload(tab.id, domain));
                });
            });
        });
        return true;
    }

    if (request.action === "domScanResult") {
        const tabId = sender.tab ? sender.tab.id : null;
        const url = sender.tab ? sender.tab.url : null;
        if (tabId && url && url.startsWith("http")) {
            tabTrapsCache.set(tabId, Array.isArray(request.traps) ? request.traps : []);
            const prevSignals = tabSignalsCache.get(tabId) || {};
            tabSignalsCache.set(tabId, { ...prevSignals, ...(request.pageSignals || {}) });
            const domain = new URL(url).hostname;
            const cached = getCachedDomain(domain) || { status: "none", domain, agents: [], surfaces: [], aiRobots: [], platform: detectPlatformContext(url) };
            updateBadge(tabId, cached);
            notifyTabHud(tabId, domain);
        }
        return false;
    }

    if (request.action === "clipboardWarning") {
        const tabId = sender.tab ? sender.tab.id : null;
        const url = sender.tab ? sender.tab.url : null;
        if (tabId && url && url.startsWith("http")) {
            const prevSignals = tabSignalsCache.get(tabId) || {};
            tabSignalsCache.set(tabId, {
                ...prevSignals,
                clipboardFlagged: true,
                clipboardAutoStripped: Boolean(request.autoStripped),
                clipboardReason: request.reason || "Hidden prompt-injection in copied text",
            });
            const domain = new URL(url).hostname;
            const cached = getCachedDomain(domain) || { status: "none", domain, agents: [], surfaces: [], aiRobots: [], platform: detectPlatformContext(url) };
            updateBadge(tabId, cached);
            notifyTabHud(tabId, domain);
        }
        return false;
    }

    if (request.action === "setDomainPolicy" && request.domain) {
        const policy = request.policy || "standard";
        if (policy === "standard") {
            delete domainPolicies[request.domain];
        } else {
            domainPolicies[request.domain] = policy;
        }
        if (chrome.storage && chrome.storage.local) {
            chrome.storage.local.set({ identabarPolicies: domainPolicies });
        }
        sendResponse({ ok: true, policy });
        return false;
    }

    if (request.action === "agentMetaFound" && request.agentId) {
        const tabId = sender.tab ? sender.tab.id : null;
        const url = sender.tab ? sender.tab.url : null;
        if (tabId && url) {
            resolveMetaAgent(tabId, url, request.agentId);
        }
    }
});

async function resolveMetaAgent(tabId, url, agentId) {
    try {
        const parsedUrl = new URL(url);
        const domain = parsedUrl.hostname;

        const agentAttestation = await fetchRegistryAttestation(agentId, domain);
        if (agentAttestation) {
            const cached = getCachedDomain(domain) || { status: "none", domain, agents: [], surfaces: [], aiRobots: [] };
            cached.status = "found";
            if (!cached.agents) cached.agents = [];

            const exists = cached.agents.some((a) => a.agent_id === agentAttestation.agent_id);
            if (!exists) {
                cached.agents.push(agentAttestation);
            }

            setCachedDomain(domain, cached);
            updateBadge(tabId, cached);
        }
    } catch (e) {
        console.error("[IdentaBar] Error resolving meta agent:", e);
    }
}
