import * as vscode from "vscode";
import * as path from "path";

const INJECTION_PATTERNS = [
    /\bignore\s+(all\s+)?(previous|prior|above)\s+instructions?\b/i,
    /\bdisregard\s+(all\s+)?(previous|prior|above)\s+instructions?\b/i,
    /\bforget\s+(all\s+)?(previous|prior)\s+(instructions?|context)\b/i,
    /\byou\s+are\s+now\s+(in\s+)?(developer|admin|jailbreak|unrestricted)\s+mode\b/i,
    /\bnew\s+system\s+(prompt|instruction|directive)\b/i,
    /\boverride\s+(system\s+)?instructions?\b/i,
    /\b(exfiltrate|leak|steal|send)\s+(all\s+)?(cookies|tokens|credentials|secrets|passwords|session)\b/i,
    /(<\|system\|>|<\|im_start\|>system|\[INST\]|<<SYS>>)/i,
];

const UNICODE_TAG_RE = /[\u{E0000}-\u{E007F}]+/gu;
const BIDI_OR_ZW_RE = /[\u202A-\u202E\u2066-\u2069]|[\u200B-\u200F\u2060-\u2064]{3,}/g;
const HTML_COMMENT_RE = /<!--([\s\S]*?)-->/g;

const TARGET_BASENAMES = new Set([
    "creduent.json",
    "agent.json",
    ".mcp.json",
    "mcp.json",
    "agent-card.json",
    "skill.md",
    "agents.md",
    "readme.md",
    ".cursorrules",
]);

function shouldScanDocument(doc: vscode.TextDocument): boolean {
    if (doc.uri.scheme !== "file") return false;
    const base = path.basename(doc.fileName).toLowerCase();
    if (TARGET_BASENAMES.has(base)) return true;
    return base.endsWith(".md") || base.endsWith(".mdc");
}

function validateCreduentManifest(doc: vscode.TextDocument, diagnostics: vscode.Diagnostic[]): void {
    const base = path.basename(doc.fileName).toLowerCase();
    if (base !== "creduent.json" && base !== "agent.json") return;

    const text = doc.getText();
    if (!text.trim()) return;

    try {
        const parsed = JSON.parse(text);
        const firstLineRange = doc.lineAt(0).range;
        if (!parsed || typeof parsed !== "object") {
            diagnostics.push(
                new vscode.Diagnostic(firstLineRange, "IdentaBar: Manifest must be a JSON object.", vscode.DiagnosticSeverity.Error)
            );
            return;
        }
        if (!parsed.agent_id || typeof parsed.agent_id !== "string") {
            diagnostics.push(
                new vscode.Diagnostic(
                    firstLineRange,
                    "IdentaBar: Missing required 'agent_id' (creduent://...) field.",
                    vscode.DiagnosticSeverity.Warning
                )
            );
        } else if (!parsed.agent_id.startsWith("creduent://") && !parsed.agent_id.startsWith("agent://")) {
            diagnostics.push(
                new vscode.Diagnostic(
                    firstLineRange,
                    "IdentaBar: 'agent_id' should use the 'creduent://' URI scheme.",
                    vscode.DiagnosticSeverity.Warning
                )
            );
        }
    } catch (err: any) {
        diagnostics.push(
            new vscode.Diagnostic(
                doc.lineAt(0).range,
                `IdentaBar: Invalid JSON in ${base} (${err?.message || "parse error"}).`,
                vscode.DiagnosticSeverity.Error
            )
        );
    }
}

function scanDocumentXray(doc: vscode.TextDocument, collection: vscode.DiagnosticCollection): void {
    if (!shouldScanDocument(doc)) {
        collection.delete(doc.uri);
        return;
    }

    const diagnostics: vscode.Diagnostic[] = [];
    validateCreduentManifest(doc, diagnostics);

    const text = doc.getText();
    if (text.length <= 300_000) {
        let match: RegExpExecArray | null;

        UNICODE_TAG_RE.lastIndex = 0;
        while ((match = UNICODE_TAG_RE.exec(text)) !== null) {
            const start = doc.positionAt(match.index);
            const end = doc.positionAt(match.index + match[0].length);
            diagnostics.push(
                new vscode.Diagnostic(
                    new vscode.Range(start, end),
                    "IdentaBar X-Ray: Hidden Unicode Tag smuggling (U+E0000–U+E007F) detected.",
                    vscode.DiagnosticSeverity.Error
                )
            );
        }

        BIDI_OR_ZW_RE.lastIndex = 0;
        while ((match = BIDI_OR_ZW_RE.exec(text)) !== null) {
            const start = doc.positionAt(match.index);
            const end = doc.positionAt(match.index + match[0].length);
            diagnostics.push(
                new vscode.Diagnostic(
                    new vscode.Range(start, end),
                    "IdentaBar X-Ray: Suspicious Bidi override or hidden zero-width sequence detected.",
                    vscode.DiagnosticSeverity.Warning
                )
            );
        }

        HTML_COMMENT_RE.lastIndex = 0;
        while ((match = HTML_COMMENT_RE.exec(text)) !== null) {
            const commentBody = match[1] || "";
            const inj = INJECTION_PATTERNS.find((re) => re.test(commentBody));
            if (inj) {
                const start = doc.positionAt(match.index);
                const end = doc.positionAt(match.index + match[0].length);
                diagnostics.push(
                    new vscode.Diagnostic(
                        new vscode.Range(start, end),
                        "IdentaBar X-Ray: Prompt-injection pattern hidden inside HTML comment.",
                        vscode.DiagnosticSeverity.Warning
                    )
                );
            }
        }
    }

    collection.set(doc.uri, diagnostics);
}

export function registerXrayDiagnostics(context: vscode.ExtensionContext): void {
    const collection = vscode.languages.createDiagnosticCollection("identabar");
    context.subscriptions.push(collection);

    vscode.workspace.textDocuments.forEach((doc) => scanDocumentXray(doc, collection));

    context.subscriptions.push(
        vscode.workspace.onDidOpenTextDocument((doc) => scanDocumentXray(doc, collection)),
        vscode.workspace.onDidChangeTextDocument((e) => scanDocumentXray(e.document, collection)),
        vscode.workspace.onDidCloseTextDocument((doc) => collection.delete(doc.uri))
    );
}

