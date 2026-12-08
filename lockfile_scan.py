#!/usr/bin/env python3
"""Prüft package-lock.json-Dateien auf kompromittierte oder verwundbare Paketversionen.

Quellen der Lockfiles:
  - ein lokaler Ordner (alle package-lock.json darunter), oder
  - alle Repositories einer GitHub-Organisation über die REST-API, ohne Klonen
    (github.com oder GitHub Enterprise Server über --api-url).

Prüfungen:
  - gegen eine Liste bekannter Versionen (--bad name@version, z. B. aus einem SAP-Hinweis)
  - gegen OSV (--osv): enthält auch die OpenSSF-Liste schadhafter Pakete (MAL-...)

Beispiele:
  python3 lockfile_scan.py --dir ./repos --bad mbt@1.2.48 --osv
  GITHUB_TOKEN=... python3 lockfile_scan.py --github-org meine-org --osv
  GITHUB_TOKEN=... python3 lockfile_scan.py --github-org sap-team \\
      --api-url https://github.example.com/api/v3 --osv --webhook "$WEBHOOK_URL"

Exit-Codes: 0 keine Treffer, 1 Treffer, 2 nichts geprüft (Pfad fehlt, keine Lockfiles),
3 unvollständig (Repositories übersprungen, Dateiliste gekürzt oder Limit erreicht).
So schlägt ein geplanter Job bei Treffern und bei Lücken fehl.
"""
import argparse
import json
import os
import pathlib
import sys
import urllib.error
import urllib.parse
import urllib.request


def packages_from_lock(data):
    found = set()
    for key, meta in (data.get("packages") or {}).items():  # lockfileVersion 2 und 3
        if key and "version" in meta:
            found.add((meta.get("name") or key.split("node_modules/")[-1], meta["version"]))

    def walk(deps):  # lockfileVersion 1
        for name, meta in (deps or {}).items():
            if "version" in meta:
                found.add((name, meta["version"]))
            walk(meta.get("dependencies"))

    if "packages" not in data:
        walk(data.get("dependencies"))
    return found


def http_json(url, token=None, accept="application/vnd.github+json"):
    headers = {"Accept": accept, "User-Agent": "lockfile-scan"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    with urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=60) as resp:
        return json.load(resp)


def locks_from_github(org, api, token, limit):
    inventory, repos, page = {}, [], 1
    gaps = []
    while len(repos) < limit:
        batch = http_json(f"{api}/orgs/{org}/repos?per_page=100&page={page}&type=all", token)
        if not batch:
            break
        repos += [r for r in batch if not r.get("archived")]
        page += 1
    for repo in repos[:limit]:
        name, branch = repo["full_name"], repo["default_branch"]
        if repo.get("size") == 0:  # leeres Repo, keine Lockfiles möglich
            continue
        try:
            tree = http_json(f"{api}/repos/{name}/git/trees/{urllib.parse.quote(branch)}?recursive=1", token)
        except urllib.error.HTTPError as exc:
            if exc.code == 409:  # leeres Repo ohne Commits
                continue
            print(f"übersprungen {name}: {exc}", file=sys.stderr)
            gaps.append(f"übersprungen: {name}")
            continue
        except Exception as exc:  # Netz, keine Rechte
            print(f"übersprungen {name}: {exc}", file=sys.stderr)
            gaps.append(f"übersprungen: {name}")
            continue
        if tree.get("truncated"):
            gaps.append(f"Dateiliste gekürzt: {name}")
        for item in tree.get("tree", []):
            path = item["path"]
            if (path == "package-lock.json" or path.endswith("/package-lock.json")) and "node_modules/" not in path:
                url = f"{api}/repos/{name}/contents/{urllib.parse.quote(path)}?ref={urllib.parse.quote(branch)}"
                try:
                    data = http_json(url, token, accept="application/vnd.github.raw+json")
                except Exception as exc:  # zu groß, kein gültiges JSON, keine Rechte
                    print(f"nicht gelesen {name}:{path}: {exc}", file=sys.stderr)
                    gaps.append(f"nicht gelesen: {name}:{path}")
                    continue
                inventory[f"{name}:{path}"] = packages_from_lock(data)
    if len(repos) >= limit:
        gaps.append(f"Limit von {limit} Repositories erreicht")
    return inventory, len(repos[:limit]), gaps


def locks_from_dir(root):
    if not pathlib.Path(root).is_dir():
        print(f"Ordner nicht gefunden: {root}", file=sys.stderr)
        sys.exit(2)
    inventory = {}
    for lock in pathlib.Path(root).rglob("package-lock.json"):
        if "node_modules" not in lock.parts:
            inventory[str(lock)] = packages_from_lock(json.loads(lock.read_text()))
    return inventory


def osv_check(pairs):
    pairs, hits = sorted(pairs), {}
    for i in range(0, len(pairs), 500):
        chunk = pairs[i:i + 500]
        body = {"queries": [{"package": {"name": n, "ecosystem": "npm"}, "version": v} for n, v in chunk]}
        req = urllib.request.Request("https://api.osv.dev/v1/querybatch", data=json.dumps(body).encode(),
                                     headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=60) as resp:
            for (n, v), res in zip(chunk, json.load(resp)["results"]):
                ids = [x["id"] for x in res.get("vulns", [])]
                if ids:
                    hits[(n, v)] = ids
    return hits


def main():
    ap = argparse.ArgumentParser()
    src = ap.add_mutually_exclusive_group(required=True)
    src.add_argument("--dir")
    src.add_argument("--github-org")
    ap.add_argument("--api-url", default="https://api.github.com")
    ap.add_argument("--limit", type=int, default=1000, help="höchstens so viele Repositories")
    ap.add_argument("--bad", action="append", default=[], help="name@version, mehrfach möglich")
    ap.add_argument("--osv", action="store_true")
    ap.add_argument("--only-malware", action="store_true", help="aus OSV nur MAL-Einträge melden")
    ap.add_argument("--exclude-scope", action="append", default=[],
                    help="Scope wie @firma, dessen Pakete nicht an OSV gehen (nur Liste), mehrfach möglich")
    ap.add_argument("--webhook", default=os.environ.get("ALERT_WEBHOOK"),
                    help="URL für eine kurze JSON-Nachricht bei Treffern, sonst aus ALERT_WEBHOOK")
    args = ap.parse_args()

    bad = set()
    for item in args.bad:
        name, sep, version = item.rpartition("@")
        if not sep or not name or not version:
            ap.error(f"--bad erwartet name@version, nicht: {item}")
        bad.add((name, version))
    gaps = []
    if args.github_org:
        inventory, n_repos, gaps = locks_from_github(args.github_org, args.api_url.rstrip("/"),
                                                     os.environ.get("GITHUB_TOKEN"), args.limit)
        print(f"{n_repos} Repositories gelesen (Default-Branch), {len(gaps)} Lücken")
        for gap in gaps:
            print(f"LÜCKE  {gap}")
    else:
        inventory = locks_from_dir(args.dir)
    all_pairs = set().union(*inventory.values()) if inventory else set()
    print(f"{len(inventory)} Lockfiles, {len(all_pairs)} verschiedene Paketversionen")
    if not inventory:
        print("keine package-lock.json gefunden, nichts geprüft")
        sys.exit(2)

    scopes = tuple(s.rstrip("/") + "/" for s in args.exclude_scope)
    osv_pairs = {(n, v) for n, v in all_pairs if not (scopes and n.startswith(scopes))}
    osv_hits = osv_check(osv_pairs) if args.osv and osv_pairs else {}
    if args.only_malware:
        osv_hits = {k: [i for i in v if i.startswith("MAL-")] for k, v in osv_hits.items()}
        osv_hits = {k: v for k, v in osv_hits.items() if v}

    lines = []
    for lock, pairs in sorted(inventory.items()):
        for n, v in sorted(pairs):
            reasons = (["Liste"] if (n, v) in bad else []) + \
                      (["OSV " + ", ".join(osv_hits[(n, v)])] if (n, v) in osv_hits else [])
            if reasons:
                lines.append(f"TREFFER  {lock}  {n}@{v}  ({'; '.join(reasons)})")
    print("\n".join(lines) if lines else "keine Treffer")

    if lines and args.webhook:
        text = f"{len(lines)} Treffer in package-lock.json:\n" + "\n".join(lines[:50])
        req = urllib.request.Request(args.webhook, data=json.dumps({"text": text}).encode(),
                                     headers={"Content-Type": "application/json"})
        try:
            urllib.request.urlopen(req, timeout=30)
        except Exception as exc:  # Treffer stehen trotzdem im Log, der Job schlägt ohnehin fehl
            print(f"Webhook nicht zugestellt: {exc}", file=sys.stderr)
    sys.exit(1 if lines else (3 if gaps else 0))


if __name__ == "__main__":
    main()
