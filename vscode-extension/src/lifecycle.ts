import * as vscode from "vscode";
import * as crypto from "crypto";
import * as dns from "dns";
import * as fs from "fs";
import * as path from "path";
import * as verification from "./shared/verification";

export type LifecycleStage = "Local" | "Domain-Verified" | "Registry-Registered";

export function slugifyAgentId(agentId: string): string {
    const clean = agentId.replace(/^(creduent|agent):\/\//, "").replace(/[^a-zA-Z0-9._-]+/g, "_");
    return clean.slice(0, 64) || `agent_${Date.now()}`;
}

export function findWorkspaceManifests(rootPath: string): string[] {
    const candidates = [
        path.join(rootPath, ".well-known", "creduent.json"),
        path.join(rootPath, "public", ".well-known", "creduent.json"),
        path.join(rootPath, ".creduent", "creduent.json"),
        path.join(rootPath, "creduent.json"),
        path.join(rootPath, ".well-known", "agent.json"),
        path.join(rootPath, "public", ".well-known", "agent.json"),
        path.join(rootPath, ".creduent", "agent.json"),
        path.join(rootPath, "agent.json"),
    ];

    const agentsDir = path.join(rootPath, ".creduent", "agents");
    if (fs.existsSync(agentsDir)) {
        try {
            for (const entry of fs.readdirSync(agentsDir, { withFileTypes: true })) {
                if (entry.isDirectory()) {
                    candidates.push(path.join(agentsDir, entry.name, "creduent.json"));
                }
            }
        } catch (e) {}
    }

    return candidates.filter((p, idx) => candidates.indexOf(p) === idx && fs.existsSync(p));
}

export function findWorkspacePrivateKeys(rootPath: string): string[] {
    const candidates = [path.join(rootPath, ".creduent", "private.pem"), path.join(rootPath, "private.pem")];

    const agentsDir = path.join(rootPath, ".creduent", "agents");
    if (fs.existsSync(agentsDir)) {
        try {
            for (const entry of fs.readdirSync(agentsDir, { withFileTypes: true })) {
                if (entry.isDirectory()) {
                    candidates.push(path.join(agentsDir, entry.name, "private.pem"));
                }
            }
        } catch (e) {}
    }

    return candidates.filter((p) => fs.existsSync(p));
}

export async function checkDomainTxtMatches(domain: string, agentId: string): Promise<boolean> {
    if (!domain || domain === "N/A") return false;
    try {
        const records = await Promise.race([
            dns.promises.resolveTxt(`_creduent.${domain}`),
            new Promise<string[][]>((_, reject) => setTimeout(() => reject(new Error("DNS_TIMEOUT")), 3000)),
        ]);
        const flat = records.map((r) => r.join("")).join(" ");
        return flat.includes(agentId);
    } catch {
        return false;
    }
}

export async function resolveLifecycleStage(
    domain: string,
    agentId: string,
    registryStatus: string
): Promise<LifecycleStage> {
    if (registryStatus === "trusted" || registryStatus === "verified") {
        return "Registry-Registered";
    }
    const dnsOk = await checkDomainTxtMatches(domain, agentId);
    return dnsOk ? "Domain-Verified" : "Local";
}

export async function storePrivateKeySecurely(
    context: vscode.ExtensionContext,
    agentId: string,
    privateKeyPem: string,
    keyPath: string
): Promise<void> {
    await context.secrets.store(`identabar.key.${agentId}`, privateKeyPem);
    fs.mkdirSync(path.dirname(keyPath), { recursive: true });
    if (fs.existsSync(keyPath)) {
        const backupPath = `${keyPath}.bak.${Date.now()}`;
        fs.copyFileSync(keyPath, backupPath);
        try {
            fs.chmodSync(backupPath, 0o600);
        } catch (e) {}
    }
    fs.writeFileSync(keyPath, privateKeyPem, { encoding: "utf8", mode: 0o600 });
}

export async function claimExistingAgent(
    _context: vscode.ExtensionContext,
    outputChannel: vscode.OutputChannel,
    onRefresh: () => Promise<void>
): Promise<void> {
    const folders = vscode.workspace.workspaceFolders;
    if (!folders) {
        vscode.window.showErrorMessage("Open a workspace folder before claiming an existing agent.");
        return;
    }

    const agentId = await vscode.window.showInputBox({
        prompt: "Enter the existing Agent URI to claim",
        placeHolder: "creduent://yourdomain.com/agents/my-agent",
        validateInput: (v) => (v.startsWith("creduent://") || v.startsWith("agent://") ? null : "Must start with creduent://"),
    });
    if (!agentId) return;

    const config = vscode.workspace.getConfiguration("identabar");
    const registryUrl = config.get<string>("registryUrl", "https://creduent.idevsec.com");
    const res = await verification.fetchAndVerifyRegistryAttestation(agentId, registryUrl);

    if (!res || !res.attestation) {
        vscode.window.showErrorMessage(`Could not resolve ${agentId} from ${registryUrl}.`);
        return;
    }

    const rootPath = folders[0].uri.fsPath;
    const targetDir = path.join(rootPath, ".creduent", "agents", slugifyAgentId(agentId));
    fs.mkdirSync(targetDir, { recursive: true });
    const manifestPath = path.join(targetDir, "creduent.json");
    fs.writeFileSync(manifestPath, JSON.stringify(res.attestation, null, 2), "utf8");

    outputChannel.appendLine(`[IdentaBar] Claimed existing identity ${agentId} -> ${manifestPath}`);
    vscode.window.showInformationMessage(`Claimed ${agentId} into ${path.relative(rootPath, manifestPath)}.`);
    await onRefresh();
}

export async function importIdentity(
    context: vscode.ExtensionContext,
    outputChannel: vscode.OutputChannel,
    onRefresh: () => Promise<void>
): Promise<void> {
    const folders = vscode.workspace.workspaceFolders;
    if (!folders) {
        vscode.window.showErrorMessage("Open a workspace folder before importing an identity.");
        return;
    }

    const pickedManifest = await vscode.window.showOpenDialog({
        title: "Select creduent.json manifest to import",
        filters: { JSON: ["json"] },
        canSelectMany: false,
    });
    if (!pickedManifest || pickedManifest.length === 0) return;

    let manifest: any;
    try {
        manifest = JSON.parse(fs.readFileSync(pickedManifest[0].fsPath, "utf8"));
        if (!manifest || !manifest.agent_id) {
            throw new Error("Missing 'agent_id' field.");
        }
    } catch (err: any) {
        vscode.window.showErrorMessage(`Invalid manifest: ${err?.message}`);
        return;
    }

    const pickedKey = await vscode.window.showOpenDialog({
        title: "Optional: Select matching private.pem (Cancel to skip)",
        filters: { PEM: ["pem", "key"] },
        canSelectMany: false,
    });

    const rootPath = folders[0].uri.fsPath;
    const targetDir = path.join(rootPath, ".creduent", "agents", slugifyAgentId(manifest.agent_id));
    fs.mkdirSync(targetDir, { recursive: true });
    fs.writeFileSync(path.join(targetDir, "creduent.json"), JSON.stringify(manifest, null, 2), "utf8");

    if (pickedKey && pickedKey.length > 0) {
        const pem = fs.readFileSync(pickedKey[0].fsPath, "utf8");
        await storePrivateKeySecurely(context, manifest.agent_id, pem, path.join(targetDir, "private.pem"));
    }

    outputChannel.appendLine(`[IdentaBar] Imported identity ${manifest.agent_id}`);
    vscode.window.showInformationMessage(`Imported ${manifest.agent_id} into .creduent/agents/.`);
    await onRefresh();
}

export async function rotateAgentKey(
    context: vscode.ExtensionContext,
    outputChannel: vscode.OutputChannel,
    onRefresh: () => Promise<void>
): Promise<void> {
    const folders = vscode.workspace.workspaceFolders;
    if (!folders) return;

    const manifests: string[] = [];
    for (const f of folders) {
        manifests.push(...findWorkspaceManifests(f.uri.fsPath));
    }
    if (manifests.length === 0) {
        vscode.window.showErrorMessage("No creduent.json manifest found in workspace to rotate.");
        return;
    }

    const selectedPath =
        manifests.length === 1
            ? manifests[0]
            : await vscode.window.showQuickPick(manifests, { placeHolder: "Select agent manifest to rotate key" });
    if (!selectedPath) return;

    const manifest = JSON.parse(fs.readFileSync(selectedPath, "utf8"));
    if (!manifest || !manifest.agent_id) {
        vscode.window.showErrorMessage("Selected manifest is missing 'agent_id'.");
        return;
    }

    const { privateKey, publicKey } = crypto.generateKeyPairSync("ed25519", {
        publicKeyEncoding: { type: "spki", format: "pem" },
        privateKeyEncoding: { type: "pkcs8", format: "pem" },
    });
    const publicKeyBuffer = crypto.createPublicKey(publicKey).export({ format: "der", type: "spki" });
    const rawPublicKey = publicKeyBuffer.subarray(12);
    const publicKeyStr = `ed25519:${rawPublicKey.toString("base64")}`;

    const updatedObj = {
        ...manifest,
        issued_at: new Date().toISOString(),
        public_key: publicKeyStr,
    };
    delete updatedObj.signature;

    const signature = crypto.sign(null, Buffer.from(verification.canonicalize(updatedObj)), privateKey);
    const signedManifest = { ...updatedObj, signature: signature.toString("base64") };

    const keyPath = path.join(path.dirname(selectedPath), "private.pem");
    await storePrivateKeySecurely(context, manifest.agent_id, privateKey, keyPath);
    fs.copyFileSync(selectedPath, `${selectedPath}.bak.${Date.now()}`);
    fs.writeFileSync(selectedPath, JSON.stringify(signedManifest, null, 2), "utf8");

    outputChannel.appendLine(`[IdentaBar] Rotated key for ${manifest.agent_id}. New Public Key: ${publicKeyStr}`);
    vscode.window.showInformationMessage(
        `Rotated Ed25519 key for ${manifest.agent_id} (old key backed up). Republish creduent.json and revoke the old key on your registry.`
    );
    await onRefresh();
}
