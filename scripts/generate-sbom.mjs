#!/usr/bin/env node
// Generate SBOM.md from local lockfiles and local package metadata only.
// No network access. Licenses are read from metadata already on disk
// (Cargo registry cache Cargo.toml files, package-lock.json fields, Go
// module cache LICENSE files); anything not readable locally is marked
// "unknown" rather than guessed.
//
// Usage: node scripts/generate-sbom.mjs
// Honors CARGO_HOME and GOMODCACHE/GOPATH when set.

import { existsSync, readFileSync, readdirSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";

const root = new URL("..", import.meta.url).pathname;
const read = (rel) => readFileSync(join(root, rel), "utf8");

// --- Rust crates from Cargo.lock -------------------------------------------
function cargoLicense(name, version) {
  const cargoHome = process.env.CARGO_HOME || join(homedir(), ".cargo");
  const srcRoot = join(cargoHome, "registry", "src");
  if (!existsSync(srcRoot)) return "unknown";
  for (const index of readdirSync(srcRoot)) {
    const manifest = join(srcRoot, index, `${name}-${version}`, "Cargo.toml");
    if (!existsSync(manifest)) continue;
    const text = readFileSync(manifest, "utf8");
    const m = text.match(/^license\s*=\s*"([^"]+)"/m);
    if (m) return m[1];
    if (/^license-file\s*=/m.test(text)) return "see license-file in crate";
    return "unknown";
  }
  return "unknown";
}

function parseCargoLock() {
  const text = read("src-tauri/Cargo.lock");
  const pkgs = [];
  for (const block of text.split("[[package]]").slice(1)) {
    const name = block.match(/^name = "([^"]+)"/m)?.[1];
    const version = block.match(/^version = "([^"]+)"/m)?.[1];
    const source = block.match(/^source = "([^"]+)"/m)?.[1];
    if (!name || !version) continue;
    pkgs.push({
      name,
      version,
      license: source ? cargoLicense(name, version) : "workspace/path dependency",
    });
  }
  return pkgs.sort((a, b) => a.name.localeCompare(b.name) || a.version.localeCompare(b.version));
}

// --- npm packages from package-lock.json ----------------------------------
function parsePackageLock() {
  const lock = JSON.parse(read("package-lock.json"));
  const pkgs = [];
  for (const [path, meta] of Object.entries(lock.packages || {})) {
    if (!path || !meta.version) continue;
    const name = path.replace(/^.*node_modules\//, "");
    pkgs.push({ name, version: meta.version, license: meta.license || "unknown" });
  }
  const seen = new Set();
  return pkgs
    .filter((p) => {
      const key = `${p.name}@${p.version}`;
      if (seen.has(key)) return false;
      seen.add(key);
      return true;
    })
    .sort((a, b) => a.name.localeCompare(b.name));
}

// --- Go modules from mobile-sing-box/go.mod --------------------------------
function classifyLicenseText(text) {
  const head = text.slice(0, 4000);
  if (/GNU GENERAL PUBLIC LICENSE/i.test(head)) {
    if (/version 3/i.test(head)) return "GPL-3.0 (see LICENSE file in module)";
    if (/version 2/i.test(head)) return "GPL-2.0 (see LICENSE file in module)";
    return "GPL (see LICENSE file in module)";
  }
  if (/GNU LESSER GENERAL PUBLIC LICENSE/i.test(head)) return "LGPL (see LICENSE file in module)";
  if (/Apache License/i.test(head) && /Version 2\.0/.test(head)) return "Apache-2.0";
  if (/MIT License/i.test(head) || /Permission is hereby granted, free of charge/i.test(head)) return "MIT";
  if (/Redistribution and use in source and binary forms/i.test(head)) return "BSD (see LICENSE file in module)";
  if (/Mozilla Public License/i.test(head)) return "MPL (see LICENSE file in module)";
  if (/ISC License/i.test(head)) return "ISC";
  return "unknown";
}

function goModuleDir(modPath, version) {
  const gomodcache =
    process.env.GOMODCACHE ||
    join(process.env.GOPATH || join(homedir(), "go"), "pkg", "mod");
  // Module cache escapes uppercase letters as !lowercase.
  const escaped = modPath.replace(/[A-Z]/g, (c) => "!" + c.toLowerCase());
  return join(gomodcache, `${escaped}@${version}`);
}

function parseGoMod() {
  const text = read("src-tauri/mobile-sing-box/go.mod");
  const pkgs = [];
  let inRequire = false;
  for (const line of text.split("\n")) {
    const trimmed = line.trim();
    if (trimmed.startsWith("require (")) { inRequire = true; continue; }
    if (inRequire && trimmed === ")") { inRequire = false; continue; }
    const single = trimmed.match(/^require\s+(\S+)\s+(\S+)/);
    const inBlock = inRequire ? trimmed.match(/^(\S+)\s+(\S+)/) : null;
    const m = single || inBlock;
    if (!m) continue;
    const [, name, version] = m;
    let license = "unknown";
    const dir = goModuleDir(name, version);
    for (const file of ["LICENSE", "LICENSE.txt", "LICENSE.md", "COPYING", "NOTICE"]) {
      const p = join(dir, file);
      if (existsSync(p)) {
        license = classifyLicenseText(readFileSync(p, "utf8"));
        if (license !== "unknown") break;
      }
    }
    pkgs.push({ name, version, license });
  }
  return pkgs.sort((a, b) => a.name.localeCompare(b.name));
}

// --- Android Gradle dependencies (declared) --------------------------------
function parseGradleDeps() {
  const files = [
    "src-tauri/plugins/account-session/android/build.gradle.kts",
  ];
  const pkgs = [];
  for (const file of files) {
    if (!existsSync(join(root, file))) continue;
    const text = read(file);
    for (const m of text.matchAll(/(?:implementation|api|compileOnly)\("([^":]+):([^":]+):([^"]+)"\)/g)) {
      pkgs.push({ name: `${m[1]}:${m[2]}`, version: m[3], license: "unknown (not in local metadata)" });
    }
  }
  return pkgs;
}

function table(title, pkgs) {
  const lines = [`## ${title} (${pkgs.length})`, "", "| Name | Version | License |", "|---|---|---|"];
  for (const p of pkgs) lines.push(`| ${p.name} | ${p.version} | ${p.license} |`);
  lines.push("");
  return lines.join("\n");
}

const cargo = parseCargoLock();
const npm = parsePackageLock();
const go = parseGoMod();
const gradle = parseGradleDeps();

const singBox = go.find((p) => p.name === "github.com/sagernet/sing-box");

const out = `# MuseAIX SBOM

Generated by \`scripts/generate-sbom.mjs\` from \`src-tauri/Cargo.lock\`,
\`package-lock.json\`, \`src-tauri/mobile-sing-box/go.mod\`, and declared
Android Gradle dependencies. Licenses come from package metadata already
on the build machine (Cargo registry cache, package-lock fields, Go
module cache LICENSE files); entries that could not be read locally are
marked \`unknown\` and must be verified before distribution. This is a
component inventory, not legal advice.

MuseAIX itself is Apache-2.0 (see LICENSE/NOTICE), based on
multi-agent-account-manager by ldjx7 (Apache-2.0).

> **sing-box**: the embedded sing-box engine
> (${singBox ? `${singBox.name} ${singBox.version}` : "github.com/sagernet/sing-box"})
> is licensed under **${singBox ? singBox.license : "unknown"}** according
> to the LICENSE file in the local Go module cache, with an additional
> clause that no derivative work may use the sing-box name or imply
> association without prior consent. GPL obligations for distributing
> binaries that embed sing-box must be reviewed before any public
> release; this SBOM records the fact, it does not resolve it.

${table("Rust crates (Cargo.lock)", cargo)}
${table("npm packages (package-lock.json)", npm)}
${table("Go modules (mobile-sing-box/go.mod)", go)}
${table("Android Gradle dependencies (declared)", gradle)}
`;

writeFileSync(join(root, "SBOM.md"), out);
console.log(
  `SBOM.md written: ${cargo.length} crates, ${npm.length} npm, ${go.length} go modules, ${gradle.length} gradle deps`,
);
