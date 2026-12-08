#!/usr/bin/env python3
"""Prüft package-lock.json-Dateien auf kompromittierte oder verwundbare Paketversionen.

Quellen der Lockfiles:
  - ein lokaler Ordner (alle package-lock.json darunter), oder
  - alle Repositories einer GitHub-Organisation (oder eines Kontos) über die REST-API, ohne Klonen
    (github.com oder GitHub Enterprise Server über --api-url). Geprüft wird der Default-Branch,
    mit --branch zusätzlich weitere Branches, etwa die, aus denen deployt wird.

Kennzeichnen (--mark-issues): Bei Treffern legt der Scan im betroffenen Repository ein Issue mit
Label und Paketliste an oder aktualisiert es. Hat ein vollständig gelesenes Repository keine Treffer
mehr, schließt er ein offenes Issue mit diesem Label. Das Token braucht dafür Schreibrecht auf Issues.

Prüfungen:
  - gegen eine Liste bekannter Versionen (--bad name@version, z. B. aus einem SAP-Hinweis)
  - gegen OSV (--osv): enthält auch die OpenSSF-Liste schadhafter Pakete (MAL-...)

Beispiele:
  python3 lockfile_scan.py --dir ./repos --bad mbt@1.2.48 --osv
  GITHUB_TOKEN=... python3 lockfile_scan.py --github-org meine-org --osv
  GITHUB_TOKEN=... python3 lockfile_scan.py --github-org sap-team \\
      --api-url https://github.example.com/api/v3 --osv --webhook "$WEBHOOK_URL"
  GITHUB_TOKEN=... python3 lockfile_scan.py --github-org meine-org --branch release \\
      --osv --only-malware --mark-issues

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


def http_send(url, token, method, body):
    req = urllib.request.Request(url, data=json.dumps(body).encode(), method=method,
                                 headers={"Accept": "application/vnd.github+json", "User-Agent": "lockfile-scan",
                                          "Authorization": f"Bearer {token}", "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=60) as resp:
        raw = resp.read()
        return json.loads(raw) if raw else {}


def list_repos(org, api, token, limit, only):
    if only:  # gezielte Repositories, etwa für einen Pilot
        return [http_json(f"{api}/repos/{name}", token) for name in only]
    base = f"{api}/orgs/{org}/repos?type=all"
    try:
        http_json(f"{base}&per_page=1", token)
    except urllib.error.HTTPError as exc:
        if exc.code != 404:
            raise
        base = f"{api}/users/{org}/repos?type=owner"  # Konto statt Organisation
    repos, page = [], 1
    while len(repos) < limit:
        batch = http_json(f"{base}&per_page=100&page={page}", token)
        if not batch:
            break
        repos += [r for r in batch if not r.get("archived")]
        page += 1
    return repos


def locks_from_github(org, api, token, limit, extra_branches=(), only=()):
    """Liefert {(repo, branch, pfad): pakete}, Anzahl Repos, Lücken und die Repos ohne Lücke."""
    inventory, gaps, complete = {}, [], set()
    repos = list_repos(org, api, token, limit, only)
    for repo in repos[:limit]:
        name, default = repo["full_name"], repo["default_branch"]
        if repo.get("size") == 0:  # leeres Repo, keine Lockfiles möglich
            complete.add(name)
            continue
        repo_ok = True
        for branch in [default] + [b for b in extra_branches if b != default]:
            ref = urllib.parse.quote(branch, safe="")
            try:
                tree = http_json(f"{api}/repos/{name}/git/trees/{ref}?recursive=1", token)
            except urllib.error.HTTPError as exc:
                if exc.code == 409:  # leeres Repo ohne Commits
                    break
                if exc.code == 404 and branch != default:  # Branch gibt es in diesem Repo nicht
                    continue
                print(f"übersprungen {name}@{branch}: {exc}", file=sys.stderr)
                gaps.append(f"übersprungen: {name}@{branch}")
                repo_ok = False
                continue
            except Exception as exc:  # Netz, keine Rechte
                print(f"übersprungen {name}@{branch}: {exc}", file=sys.stderr)
                gaps.append(f"übersprungen: {name}@{branch}")
                repo_ok = False
                continue
            if tree.get("truncated"):
                gaps.append(f"Dateiliste gekürzt: {name}@{branch}")
                repo_ok = False
            for item in tree.get("tree", []):
                path = item["path"]
                if (path == "package-lock.json" or path.endswith("/package-lock.json")) and "node_modules/" not in path:
                    url = f"{api}/repos/{name}/contents/{urllib.parse.quote(path)}?ref={ref}"
                    try:
                        data = http_json(url, token, accept="application/vnd.github.raw+json")
                    except Exception as exc:  # zu groß, kein gültiges JSON, keine Rechte
                        print(f"nicht gelesen {name}@{branch}:{path}: {exc}", file=sys.stderr)
                        gaps.append(f"nicht gelesen: {name}@{branch}:{path}")
                        repo_ok = False
                        continue
                    inventory[(name, branch, path)] = packages_from_lock(data)
        if repo_ok:
            complete.add(name)
    if len(repos) >= limit and not only:
        gaps.append(f"Limit von {limit} Repositories erreicht")
    return inventory, len(repos[:limit]), gaps, complete


ISSUE_TITLE = "Schadpaket in package-lock.json"


def issue_body(rows):
    lines = ["Der Lockfile-Scan hat in diesem Repository bekannte Schadpakete gefunden.", "",
             "| Branch | Lockfile | Paket | Quelle |", "|---|---|---|---|"]
    lines += [f"| {b} | {p} | {pkg} | {why} |" for b, p, pkg, why in sorted(rows)]
    lines += ["", "Was zu tun ist: betroffene Version anheben, Lockfile neu erzeugen, Build neu starten. "
              "Wurde die Version schon installiert, die Maßnahmen aus der Meldung umsetzen.",
              "", "Der Scan schließt dieses Issue selbst, sobald keine Treffer mehr da sind."]
    return "\n".join(lines)


def open_issues(api, token, repo, label):
    items = http_json(f"{api}/repos/{repo}/issues?state=open&labels={urllib.parse.quote(label)}&per_page=20", token)
    return [i for i in items if "pull_request" not in i]


def mark_repos(api, token, hits, clean, label):
    """hits: {repo: [(branch, pfad, paket, quelle)]}, clean: Repos ohne Treffer und ohne Lücke."""
    problems = []
    for repo, rows in sorted(hits.items()):
        try:
            try:
                http_json(f"{api}/repos/{repo}/labels/{urllib.parse.quote(label)}", token)
            except urllib.error.HTTPError as exc:
                if exc.code != 404:
                    raise
                http_send(f"{api}/repos/{repo}/labels", token, "POST",
                          {"name": label, "color": "b60205", "description": "Bekanntes Schadpaket in einem Lockfile"})
            body, found = issue_body(rows), open_issues(api, token, repo, label)
            if found:
                issue = found[0]
                if (issue.get("body") or "").strip() != body.strip():
                    http_send(f"{api}/repos/{repo}/issues/{issue['number']}", token, "PATCH", {"body": body})
                    print(f"MARKIERT  {repo}  Issue #{issue['number']} aktualisiert")
                else:
                    print(f"MARKIERT  {repo}  Issue #{issue['number']} unverändert")
            else:
                issue = http_send(f"{api}/repos/{repo}/issues", token, "POST",
                                  {"title": ISSUE_TITLE, "body": body, "labels": [label]})
                print(f"MARKIERT  {repo}  Issue #{issue['number']} angelegt: {issue.get('html_url', '')}")
        except Exception as exc:  # keine Rechte, Issues abgeschaltet
            print(f"nicht markiert {repo}: {exc}", file=sys.stderr)
            problems.append(f"nicht markiert: {repo}")
    for repo in sorted(clean):
        try:
            for issue in open_issues(api, token, repo, label):
                http_send(f"{api}/repos/{repo}/issues/{issue['number']}/comments", token, "POST",
                          {"body": "Der Lockfile-Scan findet keine Treffer mehr. Issue wird geschlossen."})
                http_send(f"{api}/repos/{repo}/issues/{issue['number']}", token, "PATCH", {"state": "closed"})
                print(f"ENTWARNUNG  {repo}  Issue #{issue['number']} geschlossen")
        except Exception as exc:
            print(f"nicht entwarnt {repo}: {exc}", file=sys.stderr)
            problems.append(f"nicht entwarnt: {repo}")
    return problems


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
    src.add_argument("--github-org", help="Organisation oder Konto")
    ap.add_argument("--repo", action="append", default=[],
                    help="nur dieses Repository (owner/name), mehrfach möglich, etwa für einen Pilot")
    ap.add_argument("--branch", action="append", default=[],
                    help="zusätzlich zum Default-Branch prüfen, falls vorhanden, mehrfach möglich")
    ap.add_argument("--mark-issues", action="store_true",
                    help="betroffene Repositories mit Issue und Label kennzeichnen, Issue bei Entwarnung schließen")
    ap.add_argument("--label", default="schadpaket", help="Label für --mark-issues")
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
    gaps, complete = [], set()
    if (args.mark_issues or args.branch or args.repo) and not args.github_org:
        ap.error("--repo, --branch und --mark-issues gehen nur mit --github-org")
    token, api = os.environ.get("GITHUB_TOKEN"), args.api_url.rstrip("/")
    if args.github_org:
        inventory, n_repos, gaps, complete = locks_from_github(args.github_org, api, token, args.limit,
                                                               args.branch, args.repo)
        scope = "Default-Branch" + ("".join(f", {b}" for b in args.branch) if args.branch else "")
        print(f"{n_repos} Repositories gelesen ({scope}), {len(gaps)} Lücken")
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

    lines, hits = [], {}
    for lock, pairs in sorted(inventory.items()):
        for n, v in sorted(pairs):
            reasons = (["Liste"] if (n, v) in bad else []) + \
                      (["OSV " + ", ".join(osv_hits[(n, v)])] if (n, v) in osv_hits else [])
            if reasons:
                if isinstance(lock, tuple):
                    repo, branch, path = lock
                    where = f"{repo}@{branch}:{path}"
                    hits.setdefault(repo, []).append((branch, path, f"{n}@{v}", "; ".join(reasons)))
                else:
                    where = lock
                lines.append(f"TREFFER  {where}  {n}@{v}  ({'; '.join(reasons)})")
    print("\n".join(lines) if lines else "keine Treffer")

    if args.mark_issues:
        if not token:
            ap.error("--mark-issues braucht GITHUB_TOKEN mit Schreibrecht auf Issues")
        gaps += mark_repos(api, token, hits, complete - set(hits), args.label)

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
