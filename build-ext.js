const fs = require("fs");
const path = require("path");

const rootDir = __dirname;
const srcExtDir = path.join(rootDir, "browser-extension");
const sharedSrcDir = path.join(rootDir, "shared");
const distRoot = path.join(rootDir, "dist");

function copyDirDereferenced(src, dest) {
    fs.mkdirSync(dest, { recursive: true });
    const entries = fs.readdirSync(src, { withFileTypes: true });
    for (const entry of entries) {
        if (entry.name === ".DS_Store") continue;
        const srcPath = path.join(src, entry.name);
        const destPath = path.join(dest, entry.name);
        const realStat = fs.statSync(srcPath);
        if (realStat.isDirectory()) {
            copyDirDereferenced(srcPath, destPath);
        } else {
            fs.copyFileSync(srcPath, destPath);
        }
    }
}

function buildTarget(targetName, transformManifest) {
    const outDir = path.join(distRoot, targetName);
    if (fs.existsSync(outDir)) {
        fs.rmSync(outDir, { recursive: true, force: true });
    }
    copyDirDereferenced(srcExtDir, outDir);

    // Ensure shared/ is always present as real files (not symlink/junction)
    const outShared = path.join(outDir, "shared");
    if (fs.existsSync(outShared)) {
        fs.rmSync(outShared, { recursive: true, force: true });
    }
    copyDirDereferenced(sharedSrcDir, outShared);

    const manifestPath = path.join(outDir, "manifest.json");
    const manifest = JSON.parse(fs.readFileSync(manifestPath, "utf8"));
    const updated = transformManifest(manifest);
    fs.writeFileSync(manifestPath, JSON.stringify(updated, null, 4) + "\n", "utf8");
    console.log(`[build-ext] Built ${targetName} -> ${outDir}`);
}

buildTarget("chrome", (m) => {
    const out = { ...m };
    delete out.browser_specific_settings;
    out.background = {
        service_worker: "background/background.js",
    };
    return out;
});

buildTarget("firefox", (m) => {
    const out = { ...m };
    out.background = {
        scripts: ["lib/browser-compat.js", "shared/verification.js", "background/background.js"],
    };
    return out;
});

buildTarget("safari", (m) => {
    const out = { ...m };
    delete out.browser_specific_settings;
    out.background = {
        scripts: ["lib/browser-compat.js", "shared/verification.js", "background/background.js"],
    };
    return out;
});

