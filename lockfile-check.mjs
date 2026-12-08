#!/usr/bin/env node
// Prüft alle package-lock.json unterhalb eines Ordners vor dem Build auf schadhafte Paketversionen.
// Quellen: OSV (nur MAL-Einträge, also bekannte Schadpakete) und eine Liste aus einem Hinweis.
// Ohne Abhängigkeiten, läuft mit Node 18 oder neuer. Es wird nichts installiert.
//
// Aufruf:  node lockfile-check.mjs [ordner] [--bad name@version ...] [--all-osv] [--no-osv]
// Liste auch über die Umgebungsvariable BAD_PACKAGES, durch Leerzeichen getrennt.
// Exit: 0 keine Treffer, 1 Treffer, 2 keine Lockfiles gefunden, 3 OSV nicht erreichbar und kein Treffer aus der Liste.

import { readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative } from "node:path";

const args = process.argv.slice(2);
let root = ".";
const bad = new Set((process.env.BAD_PACKAGES || "").split(/\s+/).filter(Boolean));
let allOsv = false;
let useOsv = true;
for (let i = 0; i < args.length; i++) {
  if (args[i] === "--bad") bad.add(args[++i]);
  else if (args[i] === "--all-osv") allOsv = true;
  else if (args[i] === "--no-osv") useOsv = false;
  else root = args[i];
}

function findLocks(dir, out = []) {
  for (const name of readdirSync(dir)) {
    if (name === "node_modules" || name === ".git") continue;
    const p = join(dir, name);
    if (statSync(p).isDirectory()) findLocks(p, out);
    else if (name === "package-lock.json" || name === "npm-shrinkwrap.json") out.push(p);
  }
  return out;
}

function packagesFromLock(data) {
  const found = new Set();
  for (const [key, meta] of Object.entries(data.packages || {})) {
    if (key && meta.version) found.add(`${meta.name || key.split("node_modules/").pop()}@${meta.version}`);
  }
  const walk = (deps) => {
    for (const [name, meta] of Object.entries(deps || {})) {
      if (meta.version) found.add(`${name}@${meta.version}`);
      walk(meta.dependencies);
    }
  };
  if (!data.packages) walk(data.dependencies);
  return found;
}

function split(pkg) {
  const at = pkg.lastIndexOf("@");
  return [pkg.slice(0, at), pkg.slice(at + 1)];
}

async function osv(pkgs) {
  const hits = new Map();
  const list = [...pkgs].sort();
  for (let i = 0; i < list.length; i += 500) {
    const chunk = list.slice(i, i + 500);
    const res = await fetch("https://api.osv.dev/v1/querybatch", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ queries: chunk.map((p) => { const [name, version] = split(p); return { package: { name, ecosystem: "npm" }, version }; }) }),
    });
    if (!res.ok) throw new Error(`OSV antwortet mit ${res.status}`);
    const { results } = await res.json();
    results.forEach((r, k) => {
      const ids = (r.vulns || []).map((v) => v.id).filter((id) => allOsv || id.startsWith("MAL-"));
      if (ids.length) hits.set(chunk[k], ids);
    });
  }
  return hits;
}

const locks = findLocks(root);
if (!locks.length) {
  console.log("keine package-lock.json gefunden, nichts geprüft");
  process.exit(2);
}
const inventory = new Map(locks.map((l) => [relative(root, l) || l, packagesFromLock(JSON.parse(readFileSync(l, "utf8")))]));
const all = new Set([...inventory.values()].flatMap((s) => [...s]));
console.log(`${locks.length} Lockfiles, ${all.size} verschiedene Paketversionen`);

let osvHits = new Map();
let osvFailed = false;
if (useOsv) {
  try {
    osvHits = await osv(all);
  } catch (e) {
    osvFailed = true;
    console.log(`OSV nicht erreichbar: ${e.message}, geprüft wird nur gegen die Liste`);
  }
}

const lines = [];
for (const [lock, pkgs] of inventory) {
  for (const p of [...pkgs].sort()) {
    const why = [];
    if (bad.has(p)) why.push("Liste");
    if (osvHits.has(p)) why.push(`OSV ${osvHits.get(p).join(", ")}`);
    if (why.length) lines.push(`TREFFER  ${lock}  ${p}  (${why.join("; ")})`);
  }
}
console.log(lines.length ? lines.join("\n") : "keine Treffer");
process.exit(lines.length ? 1 : osvFailed ? 3 : 0);
