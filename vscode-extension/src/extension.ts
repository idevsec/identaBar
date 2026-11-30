import * as vscode from "vscode";
import * as crypto from "crypto";
import * as path from "path";
import * as fs from "fs";
import * as http from "http";
import * as https from "https";
import * as dns from "dns";
import * as verification from "./shared/verification";
import { registerXrayDiagnostics } from "./xrayDiagnostics";
import {
    findWorkspaceManifests,
    resolveLifecycleStage,
    storePrivateKeySecurely,
    claimExistingAgent,
    importIdentity,
    rotateAgentKey,
    slugifyAgentId,
} from "./lifecycle";

// Ephemeral cache to store resolved attestation documents in memory
const attestationCache = new Map<string, any>();

// Output channel for logs
let outputChannel: vscode.OutputChannel;
let statusBarItem: vscode.StatusBarItem;
let agentTreeProvider: AgentTreeProvider;
let frameworksProvider: FrameworksProvider;
let registriesProvider: RegistriesProvider;
let helpProvider: HelpProvider;
let extensionContext: vscode.ExtensionContext;

export function activate(context: vscode.ExtensionContext) {
    extensionContext = context;
    outputChannel = vscode.window.createOutputChannel("IdentaBar");
    outputChannel.appendLine("[IdentaBar] VS Code Extension Activated.");

    // Create Status Bar Item
    statusBarItem = vscode.window.createStatusBarItem(vscode.StatusBarAlignment.Right, 100);
    statusBarItem.command = "identabar.verifyWorkspace";
    statusBarItem.text = "$(shield) IdentaBar: Ready";
    statusBarItem.tooltip = "Click to scan workspace for AI Agent attestation records.";
    statusBarItem.show();
    context.subscriptions.push(statusBarItem);

    // Register Sidebar Tree Providers
    agentTreeProvider = new AgentTreeProvider();
    frameworksProvider = new FrameworksProvider();
    registriesProvider = new RegistriesProvider();
    helpProvider = new HelpProvider();
    vscode.window.registerTreeDataProvider("identabar.agentsView", agentTreeProvider);
    vscode.window.registerTreeDataProvider("identabar.frameworksView", frameworksProvider);
    vscode.window.registerTreeDataProvider("identabar.registriesView", registriesProvider);
    vscode.window.registerTreeDataProvider("identabar.helpView", helpProvider);

    // Register task start listener for zero-trust gating
    context.subscriptions.push(
        vscode.tasks.onDidStartTask((event) => {
            const config = vscode.workspace.getConfiguration("identabar");
            const strictness = config.get<string>("attestationStrictness", "standard");

            if (strictness === "strict") {
                const cachedResults = Array.from(attestationCache.values());
                if (cachedResults.length === 0) {
                    vscode.window.showErrorMessage(
                        `[IdentaBar Gating Block] Task "${event.execution.task.name}" execution blocked. Workspace agents have not been verified yet. Run verification first.`,
                        "OK"
                    );
                    event.execution.terminate();
                    return;
                }
                const hasUnverified = cachedResults.some((a) => a.status === "unverified" || a.status === "revoked");

                if (hasUnverified) {
                    vscode.window.showErrorMessage(
                        `[IdentaBar Gating Block] Task "${event.execution.task.name}" execution blocked. Active unverified or revoked agents found in workspace. Set strictness to standard/lax to bypass.`,
                        "OK"
                    );
                    event.execution.terminate();
                }
            }
        })
    );

    // Register commands
    context.subscriptions.push(
        vscode.commands.registerCommand("identabar.verifyWorkspace", async () => {
            await runWorkspaceVerification(true); // Force refresh on manual trigger
        })
    );

    context.subscriptions.push(
        vscode.commands.registerCommand("identabar.clearCache", () => {
            attestationCache.clear();
            outputChannel.appendLine("[IdentaBar] Attestation memory cache cleared.");
            vscode.window.showInformationMessage("IdentaBar attestation cache cleared successfully.");
            updateStatusBar("ready", "Cache cleared. Ready to verify.");
            agentTreeProvider.refresh([]);
        })
    );

    context.subscriptions.push(
        vscode.commands.registerCommand("identabar.createAgentIdentity", async () => {
            await createAgentIdentity();
        })
    );

    context.subscriptions.push(
        vscode.commands.registerCommand("identabar.registerDetectedAgent", async (item?: any) => {
            await createAgentIdentity(item?.label);
        })
    );

    context.subscriptions.push(
        vscode.commands.registerCommand("identabar.configureRegistry", async () => {
            vscode.commands.executeCommand("workbench.action.openSettings", "identabar.registryUrl");
        })
    );

    context.subscriptions.push(
        vscode.commands.registerCommand("identabar.openDocs", async () => {
            vscode.env.openExternal(vscode.Uri.parse("https://github.com/idevsec/Creduent"));
        })
    );

    context.subscriptions.push(
        vscode.commands.registerCommand("identabar.signFile", async (uri: vscode.Uri) => {
            await signFile(uri);
        })
    );

    context.subscriptions.push(
        vscode.commands.registerCommand("identabar.claimAgent", async () => {
            await claimExistingAgent(context, outputChannel, () => runWorkspaceVerification(true));
        })
    );

    context.subscriptions.push(
        vscode.commands.registerCommand("identabar.importIdentity", async () => {
            await importIdentity(context, outputChannel, () => runWorkspaceVerification(true));
        })
    );

    context.subscriptions.push(
        vscode.commands.registerCommand("identabar.rotateAgentKey", async () => {
            await rotateAgentKey(context, outputChannel, () => runWorkspaceVerification(true));
        })
    );

    // Auto-scan on load if enabled
    registerXrayDiagnostics(context);
    const config = vscode.workspace.getConfiguration("identabar");
    if (config.get<boolean>("enableAutomaticScanning", true)) {
        runWorkspaceVerification();
    }

    // File watcher to listen to real-time creduent.json / agent.json changes
    const agentWatcher = vscode.workspace.createFileSystemWatcher("**/{creduent,agent}.json");
    agentWatcher.onDidChange(() => {
        outputChannel.appendLine("[IdentaBar] Identity file change detected. Re-verifying...");
        runWorkspaceVerification(true);
    });
    agentWatcher.onDidCreate(() => {
        outputChannel.appendLine("[IdentaBar] New identity file detected. Re-verifying...");
        runWorkspaceVerification(true);
    });
    agentWatcher.onDidDelete(() => {
        outputChannel.appendLine("[IdentaBar] Identity file deleted. Re-verifying...");
        attestationCache.clear();
        runWorkspaceVerification(true);
    });
    context.subscriptions.push(agentWatcher);
}

export function deactivate() {
    if (statusBarItem) {
        statusBarItem.dispose();
    }
}

/**
 * Searches the workspace for agent metadata and verifies attestation records.
 */
async function runWorkspaceVerification(forceRefresh = false) {
    const folders = vscode.workspace.workspaceFolders;
    if (!folders) {
        updateStatusBar("none", "No workspace folders open.");
        return;
    }

    outputChannel.appendLine(`--- Initiating Agent Attestation Scan (Force Refresh: ${forceRefresh}) ---`);
    updateStatusBar("scanning", "Scanning workspace files...");

    const foundAgents: any[] = [];

    for (const folder of folders) {
        const rootPath = folder.uri.fsPath;
        const pathsToCheck = findWorkspaceManifests(rootPath);

        for (const filePath of pathsToCheck) {
            if (fs.existsSync(filePath)) {
                try {
                    outputChannel.appendLine(`Found agent identity configuration: ${filePath}`);
                    const content = fs.readFileSync(filePath, "utf8");
                    const agentJson = JSON.parse(content);

                    if (!agentJson.agent_id) {
                        outputChannel.appendLine('[Warning] agent.json missing required "agent_id" field.');
                        continue;
                    }

                    const res = await verifyAgentAttestation(agentJson, forceRefresh);
                    res.lifecycleStage = await resolveLifecycleStage(res.domain, res.agentId, res.status);
                    foundAgents.push(res);
                } catch (err: any) {
                    outputChannel.appendLine(`[Error] Failed to read or parse ${filePath}: ${err.message}`);
                }
            }
        }
    }

    const detected = detectAIAgents(folders);
    frameworksProvider.refresh(detected);

    if (foundAgents.length === 0) {
        outputChannel.appendLine("No agent identity records (.well-known/agent.json) found in workspace.");
        updateStatusBar("none", "No agents found");
        agentTreeProvider.refresh([]);
        return;
    }

    // Update tree view with all verified agents
    agentTreeProvider.refresh(foundAgents);

    // Set general status based on highest warning severity found
    let finalStatus = "trusted";
    let statusMessage = "All agents verified.";

    if (foundAgents.some((a) => a.status === "revoked")) {
        finalStatus = "revoked";
        statusMessage = "Revoked agent identity detected!";
    } else if (foundAgents.some((a) => a.status === "unverified")) {
        finalStatus = "unverified";
        statusMessage = "Unverified agent signatures present.";
    } else if (foundAgents.some((a) => a.status === "expired")) {
        finalStatus = "expired";
        statusMessage = "Expired attestation records present.";
    } else if (foundAgents.every((a) => a.status === "verified")) {
        finalStatus = "verified";
        statusMessage = "Agents verified successfully.";
    }

    updateStatusBar(finalStatus, statusMessage);
    outputChannel.appendLine(`Scan complete. Overall state: ${finalStatus.toUpperCase()}`);
}

/**
 * Validates agent metadata against the registry and verifies signatures locally.
 */
async function verifyAgentAttestation(agentJson: any, forceRefresh = false): Promise<any> {
    const agentId = agentJson.agent_id;
    const config = vscode.workspace.getConfiguration("identabar");
    const registryUrl = config.get<string>("registryUrl", "https://creduent.idevsec.com");

    // Check memory cache first
    if (!forceRefresh && attestationCache.has(agentId)) {
        outputChannel.appendLine(`[Cache Hit] Using cached attestation for ${agentId}`);
        return attestationCache.get(agentId);
    }

    const result: any = {
        agentId,
        owner: agentJson.owner || "Unknown",
        capabilities: agentJson.capabilities || [],
        status: "unverified",
        message: "Attestation verification failed.",
        domain: "",
        endpoint: "",
    };

    try {
        outputChannel.appendLine(`Verifying agent identity via registry: ${registryUrl}`);
        const validation = await verification.fetchAndVerifyRegistryAttestation(agentId, registryUrl);

        result.status = validation.status;
        result.message = validation.message;

        if (validation.attestation) {
            result.owner = validation.attestation.owner || result.owner;
            result.capabilities = validation.attestation.capabilities || result.capabilities;
            result.domain = validation.attestation.domain || "";
            result.endpoint = validation.attestation.endpoint || "";
        }
    } catch (err: any) {
        outputChannel.appendLine(`[Error] Verification process failed: ${err.message}`);
        result.message = `Registry check error: ${err.message}`;
    }

    return cacheAndReturn(agentId, result);
}

function cacheAndReturn(agentId: string, result: any): any {
    attestationCache.set(agentId, result);
    return result;
}

/**
 * Updates status bar colors and icons based on validation results.
 */
function updateStatusBar(status: string, message: string) {
    statusBarItem.tooltip = `IdentaBar: ${message}`;
    switch (status) {
        case "scanning":
            statusBarItem.text = "$(sync~spin) IdentaBar: Auditing...";
            statusBarItem.backgroundColor = undefined;
            break;
        case "trusted":
            statusBarItem.text = "$(verified-filled) IdentaBar: ★ TRUSTED";
            statusBarItem.backgroundColor = undefined; // Default color
            break;
        case "verified":
            statusBarItem.text = "$(verified) IdentaBar: ✓ VERIFIED";
            statusBarItem.backgroundColor = undefined;
            break;
        case "expired":
            statusBarItem.text = "$(warning) IdentaBar: ! EXPIRED";
            statusBarItem.backgroundColor = new vscode.ThemeColor("statusBarItem.warningBackground");
            break;
        case "revoked":
            statusBarItem.text = "$(error) IdentaBar: ✕ REVOKED";
            statusBarItem.backgroundColor = new vscode.ThemeColor("statusBarItem.errorBackground");
            break;
        case "unverified":
            statusBarItem.text = "$(question) IdentaBar: ? UNVERIFIED";
            statusBarItem.backgroundColor = new vscode.ThemeColor("statusBarItem.warningBackground");
            break;
        default:
            statusBarItem.text = "$(shield) IdentaBar: Ready";
            statusBarItem.backgroundColor = undefined;
    }
}

// Tree view model provider
class AgentTreeProvider implements vscode.TreeDataProvider<AgentTreeItem> {
    private _onDidChangeTreeData: vscode.EventEmitter<AgentTreeItem | undefined | null | void> =
        new vscode.EventEmitter<AgentTreeItem | undefined | null | void>();
    readonly onDidChangeTreeData: vscode.Event<AgentTreeItem | undefined | null | void> =
        this._onDidChangeTreeData.event;

    private agents: any[] = [];

    refresh(agents: any[]): void {
        this.agents = agents;
        this._onDidChangeTreeData.fire();
    }

    getTreeItem(element: AgentTreeItem): vscode.TreeItem {
        return element;
    }

    getChildren(element?: AgentTreeItem): Thenable<AgentTreeItem[]> {
        if (element) {
            if (element.contextValue === "agent") {
                const agent = this.agents.find((a) => a.agentId === element.agentId);
                if (!agent) {
                    return Promise.resolve([]);
                }

                const items = [
                    new AgentTreeItem(
                        "Status",
                        agent.status.toUpperCase(),
                        vscode.TreeItemCollapsibleState.None,
                        "status-attribute",
                        agent.status,
                        undefined,
                        agent.agentId
                    ),
                    new AgentTreeItem(
                        "Lifecycle",
                        agent.lifecycleStage || "Local",
                        vscode.TreeItemCollapsibleState.None,
                        "attribute",
                        undefined,
                        "layers",
                        agent.agentId
                    ),
                    new AgentTreeItem(
                        "Owner",
                        agent.owner,
                        vscode.TreeItemCollapsibleState.None,
                        "attribute",
                        undefined,
                        "organization",
                        agent.agentId
                    ),
                    new AgentTreeItem(
                        "Domain",
                        agent.domain || "N/A",
                        vscode.TreeItemCollapsibleState.None,
                        "attribute",
                        undefined,
                        "globe",
                        agent.agentId
                    ),
                    new AgentTreeItem(
                        "Endpoint",
                        agent.endpoint || "N/A",
                        vscode.TreeItemCollapsibleState.None,
                        "attribute",
                        undefined,
                        "cloud",
                        agent.agentId
                    ),
                ];

                // Conditional display of message (only show on warnings/failures to keep layout clean)
                if (agent.message && agent.status !== "trusted" && agent.status !== "verified") {
                    items.push(
                        new AgentTreeItem(
                            "Message",
                            agent.message,
                            vscode.TreeItemCollapsibleState.None,
                            "message-attribute",
                            undefined,
                            "warning",
                            agent.agentId
                        )
                    );
                }

                if (agent.capabilities && agent.capabilities.length > 0) {
                    items.push(
                        new AgentTreeItem(
                            "Capabilities",
                            `(${agent.capabilities.length})`,
                            vscode.TreeItemCollapsibleState.Collapsed,
                            "capabilities-folder",
                            undefined,
                            "tag",
                            agent.agentId
                        )
                    );
                }

                return Promise.resolve(items);
            }

            if (element.contextValue === "capabilities-folder") {
                const agent = this.agents.find((a) => a.agentId === element.agentId);
                if (!agent || !agent.capabilities) {
                    return Promise.resolve([]);
                }
                return Promise.resolve(
                    agent.capabilities.map(
                        (cap: string) =>
                            new AgentTreeItem(
                                cap,
                                "",
                                vscode.TreeItemCollapsibleState.None,
                                "capability-item",
                                undefined,
                                "circle-outline",
                                element.agentId
                            )
                    )
                );
            }

            return Promise.resolve([]);
        } else {
            return Promise.resolve(
                this.agents.map((a) => {
                    // Display cleaner labels for agents (strip prefix schema)
                    const cleanLabel = a.agentId.replace(/^(creduent|agent):\/\//, "");
                    const statusText = a.status.toUpperCase();
                    const desc = `${a.owner} • ${statusText}`;
                    return new AgentTreeItem(
                        cleanLabel,
                        desc,
                        vscode.TreeItemCollapsibleState.Collapsed,
                        "agent",
                        a.status,
                        undefined,
                        a.agentId
                    );
                })
            );
        }
    }
}

class AgentTreeItem extends vscode.TreeItem {
    constructor(
        label: string,
        public readonly value: string,
        public readonly collapsibleState: vscode.TreeItemCollapsibleState,
        public readonly contextValue: string,
        public readonly status?: string,
        public readonly iconName?: string,
        public readonly agentId?: string
    ) {
        super(label, collapsibleState);
        this.tooltip = value ? `${label}: ${value}` : label;
        this.description = value;

        if (iconName) {
            let iconColor: vscode.ThemeColor | undefined = undefined;
            if (iconName === "warning") {
                iconColor = new vscode.ThemeColor("charts.orange");
            } else if (iconName === "globe") {
                iconColor = new vscode.ThemeColor("charts.blue");
            } else if (iconName === "cloud") {
                iconColor = new vscode.ThemeColor("charts.purple");
            } else if (iconName === "organization") {
                iconColor = new vscode.ThemeColor("charts.green");
            }
            this.iconPath = new vscode.ThemeIcon(iconName, iconColor);
        } else if (this.contextValue === "agent") {
            this.iconPath = this.getIconForStatus(this.status);
        } else if (this.contextValue === "status-attribute") {
            this.iconPath = this.getIconForStatus(this.status);
        }
    }

    private getIconForStatus(status?: string): vscode.ThemeIcon {
        switch (status) {
            case "trusted":
                return new vscode.ThemeIcon("verified-filled", new vscode.ThemeColor("charts.yellow"));
            case "verified":
                return new vscode.ThemeIcon("verified", new vscode.ThemeColor("charts.blue"));
            case "expired":
                return new vscode.ThemeIcon("warning", new vscode.ThemeColor("charts.orange"));
            case "revoked":
                return new vscode.ThemeIcon("error", new vscode.ThemeColor("charts.red"));
            case "unverified":
            default:
                return new vscode.ThemeIcon("question", new vscode.ThemeColor("charts.gray"));
        }
    }
}

/**
 * Prompts user to configure and generate a new signed agent.json and Ed25519 keypair.
 */
async function createAgentIdentity(detectedFramework?: string) {
    const folders = vscode.workspace.workspaceFolders;
    if (!folders) {
        vscode.window.showErrorMessage("Please open a workspace folder to initialize an agent identity.");
        return;
    }

    let defaultCapabilities = "task_execution";
    if (detectedFramework) {
        const wantsToRegister = await vscode.window.showInformationMessage(
            `🤖 AI Framework (${detectedFramework}) detected! Do you want to generate a trusted Creduent identity?`,
            "Register Agent", "Cancel"
        );
        if (wantsToRegister !== "Register Agent") return;
        if (detectedFramework.toLowerCase().includes("langchain")) defaultCapabilities = "chain_execution,rag";
        else if (detectedFramework.toLowerCase().includes("crewai")) defaultCapabilities = "multi_agent_orchestration";
    }

    const agentId = await vscode.window.showInputBox({
        prompt: "Enter your Agent URI",
        placeHolder: "creduent://yourorg/youragent",
        validateInput: (text) =>
            text.startsWith("creduent://") || text.startsWith("agent://")
                ? null
                : "URI must start with creduent:// (or legacy agent://)",
    });
    if (!agentId) {
        return;
    }

    const owner = await vscode.window.showInputBox({
        prompt: "Enter Owner Organization Name",
        placeHolder: "My Organization",
    });
    if (!owner) {
        return;
    }

    const domain = await vscode.window.showInputBox({
        prompt: "Enter Domain associated with this agent identity",
        placeHolder: "myorg.com",
    });
    if (!domain) {
        return;
    }

    const capabilities = await vscode.window.showInputBox({
        prompt: "Enter Capabilities (comma separated)",
        value: defaultCapabilities,
    });
    if (capabilities === undefined) {
        return;
    }

    try {
        outputChannel.appendLine("[IdentaBar] Generating secure Ed25519 keypair...");

        // Generate Ed25519 keypair
        const { privateKey, publicKey } = crypto.generateKeyPairSync("ed25519", {
            publicKeyEncoding: { type: "spki", format: "pem" },
            privateKeyEncoding: { type: "pkcs8", format: "pem" },
        });

        // Extract raw public key bytes from SPKI (DER format starts with 12 bytes of alg OID header)
        const publicKeyBuffer = crypto.createPublicKey(publicKey).export({ format: "der", type: "spki" });
        const rawPublicKey = publicKeyBuffer.subarray(12);
        const publicKeyStr = `ed25519:${rawPublicKey.toString("base64")}`;

        // Construct metadata
        const agentObj = {
            version: "1.0",
            issued_at: new Date().toISOString(),
            agent_id: agentId,
            owner: owner,
            public_key: publicKeyStr,
            endpoint: `https://${domain}/agent`,
            capabilities: capabilities
                .split(",")
                .map((c) => c.trim())
                .filter(Boolean),
        };

        // Sign the canonical payload
        const message = verification.canonicalize(agentObj);
        const signature = crypto.sign(null, Buffer.from(message), privateKey);
        const finalAgentJson = {
            ...agentObj,
            signature: signature.toString("base64"),
        };

        // Save to workspace root (supporting multi-agent profiles + SecretStorage + backup)
        const rootPath = folders[0].uri.fsPath;
        const creduentDir = path.join(rootPath, ".creduent");
        if (!fs.existsSync(creduentDir)) {
            fs.mkdirSync(creduentDir, { recursive: true });
        }

        let agentJsonPath = path.join(creduentDir, "creduent.json");
        let privateKeyPath = path.join(creduentDir, "private.pem");

        if (fs.existsSync(agentJsonPath) || fs.existsSync(privateKeyPath)) {
            const choice = await vscode.window.showWarningMessage(
                "An existing Creduent identity already exists in .creduent/. Create a separate multi-agent profile or back up and overwrite?",
                { modal: true },
                "New Agent Profile",
                "Backup & Overwrite"
            );
            if (choice === "New Agent Profile") {
                const profileDir = path.join(creduentDir, "agents", slugifyAgentId(agentId));
                fs.mkdirSync(profileDir, { recursive: true });
                agentJsonPath = path.join(profileDir, "creduent.json");
                privateKeyPath = path.join(profileDir, "private.pem");
            } else if (choice === "Backup & Overwrite") {
                const stamp = Date.now();
                if (fs.existsSync(agentJsonPath)) {
                    fs.copyFileSync(agentJsonPath, `${agentJsonPath}.bak.${stamp}`);
                }
            } else {
                outputChannel.appendLine("[IdentaBar] Identity creation cancelled: existing .creduent files preserved.");
                return;
            }
        }

        // Write private key to OS SecretStorage + disk (0o600 with .bak backup), then manifest
        await storePrivateKeySecurely(extensionContext, agentId, privateKey, privateKeyPath);
        try {
            fs.writeFileSync(agentJsonPath, JSON.stringify(finalAgentJson, null, 2), "utf8");
        } catch (manifestErr: any) {
            vscode.window.showErrorMessage(
                `Partial identity state: private.pem was written, but creduent.json failed (${manifestErr?.message}). Existing backups in .creduent/ are preserved.`
            );
            outputChannel.appendLine(`[Error] Manifest write failed after key write: ${manifestErr?.message}`);
            return;
        }

        // Prompt user about gitignore safety
        const gitignorePath = path.join(rootPath, ".gitignore");
        let gitignoreUpdated = false;
        let gitignoreContent = "";
        if (fs.existsSync(gitignorePath)) {
            gitignoreContent = fs.readFileSync(gitignorePath, "utf8");
        }
        if (!gitignoreContent.includes(".creduent/private.pem")) {
            gitignoreContent += "\n# IdentaBar private keys\n.creduent/private.pem\n";
            fs.writeFileSync(gitignorePath, gitignoreContent, "utf8");
            gitignoreUpdated = true;
        }

        vscode.window.showInformationMessage(
            `Agent identity initialized! Metadata saved to .creduent/creduent.json. Private key saved safely ${gitignoreUpdated ? "(automatically added to .gitignore)" : "to .creduent/private.pem"}.`
        );
        outputChannel.appendLine(`[Success] Created identity for ${agentId}. Public Key: ${publicKeyStr}`);

        // Prompt to register on live registry
        const publishAction = await vscode.window.showInformationMessage(
            "Do you want to publish this identity to the Creduent Public Registry now?",
            "Yes, Publish", "No, keep local"
        );
        
        if (publishAction === "Yes, Publish") {
            const proceed = await vscode.window.showWarningMessage(
                `Prerequisites for Registration:\n1. Upload .creduent/creduent.json to https://${domain}/.well-known/creduent.json\n2. Add a DNS TXT record: _creduent.${domain} => ${agentId}\n\nHave you completed these steps?`,
                "Yes, Publish Now", "Cancel"
            );
            if (proceed !== "Yes, Publish Now") {
                outputChannel.appendLine("[IdentaBar] Registration cancelled: Prerequisites not met yet.");
                return;
            }

            // Pre-flight DNS TXT check (bounded 3s timeout)
            try {
                const txtRecords = await Promise.race([
                    dns.promises.resolveTxt(`_creduent.${domain}`),
                    new Promise<string[][]>((_, reject) => setTimeout(() => reject(new Error("DNS_TIMEOUT")), 3000)),
                ]);
                const flat = txtRecords.map((r) => r.join("")).join(" ");
                if (!flat.includes(agentId)) {
                    const cont = await vscode.window.showWarningMessage(
                        `DNS TXT record for _creduent.${domain} was found, but does not yet reference ${agentId}. Publish anyway?`,
                        "Publish Anyway", "Cancel"
                    );
                    if (cont !== "Publish Anyway") return;
                }
            } catch (dnsErr: any) {
                const cont = await vscode.window.showWarningMessage(
                    `Could not resolve DNS TXT for _creduent.${domain} (${dnsErr?.code || dnsErr?.message || "NXDOMAIN"}). Publish anyway?`,
                    "Publish Anyway", "Cancel"
                );
                if (cont !== "Publish Anyway") return;
            }

            const config = vscode.workspace.getConfiguration("identabar");
            const registryUrl = config.get<string>("registryUrl", "https://creduent.idevsec.com");
            const registerEndpoint = `${registryUrl}/registry/register`;
            const reqUrl = new URL(registerEndpoint);
            const isLocalRegistry = reqUrl.hostname === "localhost" || reqUrl.hostname === "127.0.0.1";
            if (reqUrl.protocol !== "https:" && !isLocalRegistry) {
                vscode.window.showErrorMessage("Security error: Production Creduent registries must use HTTPS.");
                outputChannel.appendLine(`[Error] Blocked insecure non-localhost registry URL: ${registerEndpoint}`);
                return;
            }
            
            const payload = JSON.stringify({
                agent_id: agentId,
                domain: domain,
                agent_json_url: `https://${domain}/.well-known/creduent.json`
            });
            
            outputChannel.appendLine(`[IdentaBar] Sending registration to ${registerEndpoint}...`);
            
            const transport = reqUrl.protocol === "http:" ? http : https;
            const req = transport.request(reqUrl, {
                method: "POST",
                timeout: 5000,
                headers: {
                    "Content-Type": "application/json",
                    "Content-Length": Buffer.byteLength(payload)
                }
            }, (res: any) => {
                let data = "";
                res.on("data", (chunk: any) => data += chunk);
                res.on("end", () => {
                    if (res.statusCode && res.statusCode >= 200 && res.statusCode < 300) {
                        let parsed: any = null;
                        try {
                            parsed = JSON.parse(data);
                        } catch (e) {}
                        if (!parsed || parsed.error || parsed.status === "error") {
                            vscode.window.showErrorMessage(`Registry returned invalid/error response: ${parsed?.error || data}`);
                            outputChannel.appendLine(`[Error] Unexpected registry body: ${data}`);
                            return;
                        }
                        if (parsed.status === "pending") {
                            vscode.window.showInformationMessage(`Registration submitted (Pending verification) for ${parsed.agent_id || agentId}.`);
                        } else {
                            vscode.window.showInformationMessage(`Successfully registered ${parsed.agent_id || agentId} on Creduent!`);
                        }
                        outputChannel.appendLine(`[Success] Registry response: ${data}`);
                        runWorkspaceVerification(true);
                    } else {
                        vscode.window.showErrorMessage(`Failed to register on Creduent. Registry returned: ${res.statusCode}`);
                        outputChannel.appendLine(`[Error] Registry response: ${data}`);
                    }
                });
            });
            
            req.on("timeout", () => {
                req.destroy();
                vscode.window.showErrorMessage("Failed to register on Creduent: Request timed out.");
                outputChannel.appendLine("[Error] Connection to Creduent registry timed out.");
            });
            
            req.on("error", (e: any) => {
                vscode.window.showErrorMessage(`Failed to connect to Creduent registry: ${e.message}`);
                outputChannel.appendLine(`[Error] ${e.message}`);
            });
            
            req.write(payload);
            req.end();
        }

    } catch (err: any) {
        vscode.window.showErrorMessage(`Failed to create agent identity: ${err.message}`);
    }
}

/**
 * Signs a workspace file using the local private key.
 */
async function signFile(fileUri: vscode.Uri) {
    if (!fileUri) {
        vscode.window.showErrorMessage("No file selected to sign.");
        return;
    }

    const folders = vscode.workspace.workspaceFolders;
    const privateKeyPath = findPrivateKey(folders);

    if (!privateKeyPath) {
        vscode.window.showErrorMessage(
            'No private key found (.creduent/private.pem) in this workspace. Run "IdentaBar: Initialize Agent Identity" first.'
        );
        return;
    }

    try {
        outputChannel.appendLine(`Signing file: ${fileUri.fsPath} using private key: ${privateKeyPath}`);
        const privateKey = fs.readFileSync(privateKeyPath, "utf8");
        const fileContent = fs.readFileSync(fileUri.fsPath);

        // Generate detached signature
        const signature = crypto.sign(null, fileContent, privateKey);
        const sigPath = `${fileUri.fsPath}.sig`;
        fs.writeFileSync(sigPath, signature.toString("base64"), "utf8");

        vscode.window.showInformationMessage(`Signature successfully created: ${path.basename(sigPath)}`);
        outputChannel.appendLine(`[Success] Detached signature generated at ${sigPath}`);
    } catch (err: any) {
        vscode.window.showErrorMessage(`Failed to sign file: ${err.message}`);
    }
}

/**
 * Searches the workspace for private.pem keys.
 */
function findPrivateKey(folders: readonly vscode.WorkspaceFolder[] | undefined): string | null {
    if (!folders) {
        return null;
    }
    for (const folder of folders) {
        const rootPath = folder.uri.fsPath;
        const pathsToCheck = [path.join(rootPath, ".creduent", "private.pem"), path.join(rootPath, "private.pem")];
        for (const p of pathsToCheck) {
            if (fs.existsSync(p)) {
                return p;
            }
        }
    }
    return null;
}

function detectAIAgents(folders: readonly vscode.WorkspaceFolder[]): string[] {
    const aiIndicators = [
        // Creduent
        "creduent",
        "creduent-client",
        // MCP SDKs (JS/TS, Python, Rust)
        "@modelcontextprotocol/sdk",
        "fastmcp",
        "mcp-server",
        "rmcp",
        "rust-mcp-sdk",
        "mcp-rs",
        // Python AI Agents & SDKs
        "langchain",
        "langgraph",
        "crewai",
        "autogen",
        "pyautogen",
        "autogen-agentchat",
        "smolagents",
        "pydantic-ai",
        "llama-index",
        "llamaindex",
        "openai-agents",
        "google-adk",
        "agno",
        "phidata",
        "semantic-kernel",
        "haystack",
        "dspy",
        "strands-agents",
        "openai",
        "anthropic",
        "google-genai",
        // JS/TS AI Agents & SDKs
        "@langchain/core",
        "@langchain/langgraph",
        "@mastra/core",
        "mastra",
        "@ai-sdk/",
        "voltagent",
        "elizaos",
        "bee-agent-framework",
        "@anthropic-ai/sdk",
        // Rust AI Agents & Inference
        "rig-core",
        "langchain-rust",
        "kalosm",
        "async-openai",
        "mistralrs",
        "autoagents",
        "llm-chain",
        "candle-core",
        "orca-rs",
    ];
    const detected = new Set<string>();

    for (const folder of folders) {
        const rootPath = folder.uri.fsPath;

        // 1. Parse package.json dependencies & devDependencies accurately
        const pkgPath = path.join(rootPath, "package.json");
        if (fs.existsSync(pkgPath)) {
            try {
                const pkg = JSON.parse(fs.readFileSync(pkgPath, "utf8"));
                const allDeps = Object.keys({
                    ...(pkg.dependencies || {}),
                    ...(pkg.devDependencies || {}),
                    ...(pkg.peerDependencies || {}),
                }).map((d) => d.toLowerCase());
                for (const dep of allDeps) {
                    for (const indicator of aiIndicators) {
                        if (dep === indicator || (indicator.endsWith("/") && dep.startsWith(indicator))) {
                            detected.add(indicator);
                        }
                    }
                }
            } catch (e) {}
        }

        // 2. Boundary-aware matching for requirements.txt, pyproject.toml, Cargo.toml
        const textFiles = [
            path.join(rootPath, "requirements.txt"),
            path.join(rootPath, "pyproject.toml"),
            path.join(rootPath, "Cargo.toml"),
        ];
        for (const filePath of textFiles) {
            if (fs.existsSync(filePath)) {
                try {
                    const content = fs
                        .readFileSync(filePath, "utf8")
                        .split(/\r?\n/)
                        .map((line) => line.replace(/#.*$/, ""))
                        .join("\n")
                        .toLowerCase();
                    for (const indicator of aiIndicators) {
                        const escaped = indicator.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
                        const boundaryRe = new RegExp(`(^|[^a-z0-9_-])${escaped}([^a-z0-9_-]|$)`, "m");
                        if (boundaryRe.test(content)) {
                            detected.add(indicator);
                        }
                    }
                } catch (e) {}
            }
        }
    }
    return Array.from(detected);
}

class FrameworksProvider implements vscode.TreeDataProvider<vscode.TreeItem> {
    private _onDidChangeTreeData: vscode.EventEmitter<vscode.TreeItem | undefined | null | void> = new vscode.EventEmitter<vscode.TreeItem | undefined | null | void>();
    readonly onDidChangeTreeData: vscode.Event<vscode.TreeItem | undefined | null | void> = this._onDidChangeTreeData.event;
    private frameworks: string[] = [];

    refresh(frameworks: string[]): void {
        this.frameworks = frameworks;
        this._onDidChangeTreeData.fire();
    }

    getTreeItem(element: vscode.TreeItem): vscode.TreeItem {
        return element;
    }

    getChildren(): Thenable<vscode.TreeItem[]> {
        if (this.frameworks.length === 0) {
            return Promise.resolve([new vscode.TreeItem("No AI Frameworks Detected", vscode.TreeItemCollapsibleState.None)]);
        }
        return Promise.resolve(this.frameworks.map(f => {
            const item = new vscode.TreeItem(f, vscode.TreeItemCollapsibleState.None);
            item.iconPath = new vscode.ThemeIcon("hubot");
            item.contextValue = "detected-framework";
            return item;
        }));
    }
}

class RegistriesProvider implements vscode.TreeDataProvider<vscode.TreeItem> {
    getTreeItem(element: vscode.TreeItem): vscode.TreeItem {
        return element;
    }
    getChildren(): Thenable<vscode.TreeItem[]> {
        const config = vscode.workspace.getConfiguration("identabar");
        const registryUrl = config.get<string>("registryUrl", "https://creduent.idevsec.com");
        
        const registryItem = new vscode.TreeItem(registryUrl, vscode.TreeItemCollapsibleState.None);
        registryItem.iconPath = new vscode.ThemeIcon("globe");
        registryItem.contextValue = "registry-url";
        
        return Promise.resolve([registryItem]);
    }
}

class HelpProvider implements vscode.TreeDataProvider<vscode.TreeItem> {
    getTreeItem(element: vscode.TreeItem): vscode.TreeItem {
        return element;
    }
    getChildren(): Thenable<vscode.TreeItem[]> {
        const docsItem = new vscode.TreeItem("Documentation", vscode.TreeItemCollapsibleState.None);
        docsItem.iconPath = new vscode.ThemeIcon("book");
        docsItem.command = {
            command: "identabar.openDocs",
            title: "Read Docs"
        };
        
        const clearCacheItem = new vscode.TreeItem("Clear Cache", vscode.TreeItemCollapsibleState.None);
        clearCacheItem.iconPath = new vscode.ThemeIcon("trash");
        clearCacheItem.command = {
            command: "identabar.clearCache",
            title: "Clear Cache"
        };
        
        return Promise.resolve([docsItem, clearCacheItem]);
    }
}
