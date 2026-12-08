#!/usr/bin/env python3
"""Prüft package-lock.json-Dateien auf kompromittierte oder verwundbare Paketversionen.

Quellen der Lockfiles:
  - ein lokaler Ordner (alle package-lock.json darunter), oder
  - alle Repositories einer GitHub-Organisation (oder eines Kontos) über die REST-API, ohne Klonen
    (github.com oder GitHub Enterprise Server über --api-url). Geprüft wird der Default-Branch,
    mit --branch zusätzlich weitere Branches, etwa die, aus denen deployt wird.

Kennzeichnen (--mark-issues): Bei Treffern legt der Scan im betroffenen Repository ein Issue mit
Label und Paketliste an oder aktualisiert es. Ein eigenes Issue erkennt er an einer unsichtbaren
Markierung im Text. Er schließt es nur, wenn das Repository ohne Lücke gelesen wurde, keine Treffer
mehr hat und der Lauf jede im Issue gemeldete Version wieder erkennen würde (gleiche Branches,
Version noch in der Liste, OSV aktiv). Das Token braucht dafür Schreibrecht auf Issues.

Trefferzeilen im Organisationsscan nennen den Ort als repo@branch:pfad.

Prüfungen:
  - gegen eine Liste bekannter Versionen (--bad name@version, z. B. aus einem SAP-Hinweis)
  - gegen OSV (--osv): enthält auch die OpenSSF-Liste schadhafter Pakete (MAL-...)

Beispiele:
  python3 lockfile_scan.py --dir ./repos --bad mbt@1.2.48 --osv
  GITHUB_TOKEN=... python3 lockfile_scan.py --github-org meine-org --osv
  GITHUB_TOKEN=... python3 lockfile_scan.py --github-org sap-team \\
      --api-url https://github.example.com/api/v3 --osv --webhook "$WEBHOOK_URL"
  GITHUB_TOKEN=... python3 lockfile_scan.py --github-org meine-org --branch release \\
      --bad-file bad-packages.txt --osv --only-malware --mark-issues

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
    if not isinstance(data, dict) or "lockfileVersion" not in data or not ("packages" in data or "dependencies" in data):
        raise ValueError("kein package-lock.json-Format")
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


class SameOriginRedirect(urllib.request.HTTPRedirectHandler):
    """Folgt Weiterleitungen, gibt das Token aber nicht an einen anderen Host weiter."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        new = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new is not None and urllib.parse.urlsplit(newurl).netloc != urllib.parse.urlsplit(req.full_url).netloc:
            new.remove_header("Authorization")
        return new


OPENER = urllib.request.build_opener(SameOriginRedirect)


def http_json(url, token=None, accept="application/vnd.github+json"):
    headers = {"Accept": accept, "User-Agent": "lockfile-scan"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    with OPENER.open(urllib.request.Request(url, headers=headers), timeout=60) as resp:
        return json.load(resp)


def http_send(url, token, method, body):
    req = urllib.request.Request(url, data=json.dumps(body).encode(), method=method,
                                 headers={"Accept": "application/vnd.github+json", "User-Agent": "lockfile-scan",
                                          "Authorization": f"Bearer {token}", "Content-Type": "application/json"})
    with OPENER.open(req, timeout=60) as resp:
        raw = resp.read()
        return json.loads(raw) if raw else {}


def paged(url, token):
    items, page = [], 1
    while True:
        batch = http_json(f"{url}&per_page=100&page={page}", token)
        items += batch
        if len(batch) < 100:
            return items
        page += 1


def list_repos(org, api, token, limit, only):
    """Liefert (repos, hinweise). Explizite Repositories werden nie gekürzt."""
    if only:  # gezielte Repositories, etwa für einen Pilot
        return [http_json(f"{api}/repos/{name}", token) for name in only], []
    kind = http_json(f"{api}/users/{org}", token).get("type")
    notes = []
    if kind == "Organization":
        base = f"{api}/orgs/{org}/repos?type=all"
    else:  # Benutzerkonto: eigene private Repos nur über /user/repos sichtbar
        try:  # Token einer App oder eines Workflows kennt /user nicht
            me = http_json(f"{api}/user", token).get("login") if token else None
        except urllib.error.HTTPError:
            me = None
        if me and me.lower() == org.lower():
            base = f"{api}/user/repos?affiliation=owner"
        else:
            base = f"{api}/users/{org}/repos?type=owner"
            notes.append(f"{org} ist ein Benutzerkonto, nur öffentliche Repositories sichtbar")
    repos, page = [], 1
    while len(repos) < limit:
        batch = http_json(f"{base}&per_page=100&page={page}", token)
        repos += [r for r in batch if not r.get("archived")]
        if len(batch) < 100:
            break
        page += 1
    return repos, notes


def locks_from_github(org, api, token, limit, extra_branches=(), only=()):
    """Liefert {(repo, branch, pfad): pakete}, Anzahl Repos, Lücken, die Repos ohne Lücke
    und je Repo die abgedeckten Branches (gelesen oder nachweislich nicht vorhanden)."""
    inventory, gaps, complete, covered = {}, [], set(), {}
    repos, notes = list_repos(org, api, token, limit, only)
    gaps += notes
    targets = repos if only else repos[:limit]
    meta = {}
    for repo in targets:
        name, default = repo["full_name"], repo["default_branch"]
        meta[name] = repo
        repo_ok, seen = True, set()
        for branch in [default] + [b for b in extra_branches if b != default]:
            ref = urllib.parse.quote(branch, safe="")
            try:
                tree = http_json(f"{api}/repos/{name}/git/trees/{ref}?recursive=1", token)
            except urllib.error.HTTPError as exc:
                text = exc.read().decode(errors="replace")
                if exc.code == 409 and "empty" in text.lower():  # leeres Repo ohne Commits
                    seen.update([default] + list(extra_branches))
                    break
                if exc.code == 404 and branch != default:  # Branch gibt es in diesem Repo nicht
                    try:
                        http_json(f"{api}/repos/{name}/branches/{ref}", token)
                    except urllib.error.HTTPError as exc2:
                        if exc2.code == 404:
                            seen.add(branch)
                            continue
                    print(f"übersprungen {name}@{branch}: Branch nicht lesbar", file=sys.stderr)
                    gaps.append(f"übersprungen: {name}@{branch}")
                    repo_ok = False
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
            branch_ok = not tree.get("truncated")
            for item in tree.get("tree", []):
                path = item["path"]
                if item.get("type") == "blob" and (path == "package-lock.json" or path.endswith("/package-lock.json")) \
                        and "node_modules/" not in path:
                    url = f"{api}/repos/{name}/git/blobs/{item['sha']}"  # dieselbe Version wie die Dateiliste
                    try:
                        inventory[(name, branch, path)] = packages_from_lock(
                            http_json(url, token, accept="application/vnd.github.raw+json"))
                    except Exception as exc:  # zu groß, kein gültiges Lockfile, keine Rechte
                        print(f"nicht gelesen {name}@{branch}:{path}: {exc}", file=sys.stderr)
                        gaps.append(f"nicht gelesen: {name}@{branch}:{path}")
                        repo_ok = branch_ok = False
            if branch_ok:
                seen.add(branch)
        covered[name] = seen
        if repo_ok:
            complete.add(name)
    if len(repos) >= limit and not only:
        gaps.append(f"Limit von {limit} Repositories erreicht")
    return inventory, len(targets), gaps, complete, covered, meta


ISSUE_TITLE = "Schadpaket in package-lock.json"
MARKER = "<!-- lockfile-scan "


def issue_state(rows):
    """Was ein späterer Lauf abdecken muss, bevor er das Issue schließen darf."""
    return {"branches": sorted({b for b, _, _, _ in rows}),
            "liste": sorted({pkg for _, _, pkg, why in rows if "Liste" in why}),
            "osv": sorted({pkg for _, _, pkg, why in rows if "OSV" in why})}


def read_state(issue):
    body = issue.get("body") or ""
    start = body.find(MARKER)
    if start < 0:
        return None
    try:
        return json.loads(body[start + len(MARKER):body.index("-->", start)])
    except ValueError:
        return None


def issue_body(rows):
    lines = [MARKER + json.dumps(issue_state(rows)) + " -->",
             "Der Lockfile-Scan hat in diesem Repository bekannte Schadpakete gefunden.", "",
             "| Branch | Lockfile | Paket | Quelle |", "|---|---|---|---|"]
    lines += [f"| {b} | {p} | {pkg} | {why} |" for b, p, pkg, why in sorted(rows)]
    lines += ["", "Was zu tun ist: betroffene Version anheben, Lockfile neu erzeugen, Build neu starten. "
              "Wurde die Version schon installiert, die Maßnahmen aus der Meldung umsetzen.",
              "", "Der Scan schließt dieses Issue selbst, sobald keine Treffer mehr da sind."]
    return "\n".join(lines)


def scanner_issues(api, token, repo, label):
    """Offene Issues dieses Scanners (Markierung oder genauer Titel), älteste zuerst, alle Seiten."""
    items = paged(f"{api}/repos/{repo}/issues?state=open&labels={urllib.parse.quote(label)}&sort=created&direction=asc",
                  token)
    return [i for i in items if "pull_request" not in i and (read_state(i) is not None or i.get("title") == ISSUE_TITLE)]


def can_close(state, covered, bad, osv_on):
    """Schließen nur, wenn dieser Lauf alles wieder erkennen würde, was das Issue meldet."""
    if not state:
        return "Issue ohne Markierung"
    missing = [b for b in state.get("branches", []) if b not in covered]
    if missing:
        return "Branch nicht geprüft: " + ", ".join(missing)
    if any(tuple(p.rsplit("@", 1)) not in bad for p in state.get("liste", [])):
        return "Version nicht mehr in der Liste"
    if state.get("osv") and not osv_on:
        return "OSV nicht aktiv"
    return None


def mark_repos(api, token, hits, clean, label, covered, meta, bad, osv_on):
    """hits: {repo: [(branch, pfad, paket, quelle)]}, clean: Repos ohne Treffer und ohne Lücke."""
    problems = []
    for repo, rows in sorted(hits.items()):
        info = meta.get(repo, {})
        if info.get("archived") or info.get("has_issues") is False:
            print(f"nicht markiert {repo}: archiviert oder Issues abgeschaltet", file=sys.stderr)
            problems.append(f"nicht markiert: {repo}")
            continue
        try:
            try:
                http_json(f"{api}/repos/{repo}/labels/{urllib.parse.quote(label)}", token)
            except urllib.error.HTTPError as exc:
                if exc.code != 404:
                    raise
                http_send(f"{api}/repos/{repo}/labels", token, "POST",
                          {"name": label, "color": "b60205", "description": "Bekanntes Schadpaket in einem Lockfile"})
            body, found = issue_body(rows), scanner_issues(api, token, repo, label)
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
        info = meta.get(repo, {})
        if info.get("archived") or info.get("has_issues") is False:
            continue
        try:
            for issue in scanner_issues(api, token, repo, label):
                reason = can_close(read_state(issue), covered.get(repo, set()), bad, osv_on)
                if reason:
                    print(f"OFFEN  {repo}  Issue #{issue['number']} bleibt offen ({reason})")
                    continue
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
            results = json.load(resp).get("results")
        if not isinstance(results, list) or len(results) != len(chunk):
            raise ValueError("OSV-Antwort unvollständig")
        for (n, v), res in zip(chunk, results):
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
    ap.add_argument("--bad-file", help="Textdatei mit einer Zeile je name@version, # für Kommentare, etwa bad-packages.txt")
    ap.add_argument("--osv", action="store_true")
    ap.add_argument("--only-malware", action="store_true", help="aus OSV nur MAL-Einträge melden")
    ap.add_argument("--exclude-scope", action="append", default=[],
                    help="Scope wie @firma, dessen Pakete nicht an OSV gehen (nur Liste), mehrfach möglich")
    ap.add_argument("--webhook", default=os.environ.get("ALERT_WEBHOOK"),
                    help="URL für eine kurze JSON-Nachricht bei Treffern, sonst aus ALERT_WEBHOOK")
    args = ap.parse_args()

    bad = set()
    if args.bad_file:
        try:
            listed = [l.split("#", 1)[0].strip() for l in pathlib.Path(args.bad_file).read_text().splitlines()]
        except OSError as exc:
            ap.error(f"Liste nicht lesbar: {exc}")
        args.bad += [l for l in listed if l]
        print(f"Liste geladen: {len([l for l in listed if l])} Einträge")
    for item in args.bad:
        name, sep, version = item.rpartition("@")
        if not sep or not name or not version:
            ap.error(f"--bad erwartet name@version, nicht: {item}")
        bad.add((name, version))
    gaps, complete, covered, meta = [], set(), {}, {}
    if (args.mark_issues or args.branch or args.repo) and not args.github_org:
        ap.error("--repo, --branch und --mark-issues gehen nur mit --github-org")
    token, api = os.environ.get("GITHUB_TOKEN"), args.api_url.rstrip("/")
    local = urllib.parse.urlsplit(args.api_url).hostname in ("localhost", "127.0.0.1")
    if not (args.api_url.startswith("https://") or local):
        ap.error("--api-url muss mit https:// beginnen")
    if args.github_org:
        try:
            inventory, n_repos, gaps, complete, covered, meta = locks_from_github(
                args.github_org, api, token, args.limit, args.branch, args.repo)
        except Exception as exc:  # Liste der Repositories nicht lesbar, keine Rechte
            print(f"Repositories nicht lesbar: {exc}", file=sys.stderr)
            sys.exit(3)
        scope = "Default-Branch" + ("".join(f", {b}" for b in args.branch) if args.branch else "")
        print(f"{n_repos} Repositories gelesen ({scope}), {len(gaps)} Lücken")
        for gap in gaps:
            print(f"LÜCKE  {gap}")
    else:
        inventory = locks_from_dir(args.dir)
    all_pairs = set().union(*inventory.values()) if inventory else set()
    print(f"{len(inventory)} Lockfiles, {len(all_pairs)} verschiedene Paketversionen")
    if args.mark_issues and not token:
        ap.error("--mark-issues braucht GITHUB_TOKEN mit Schreibrecht auf Issues")
    checks_on = bool(bad) or args.osv
    if not inventory:
        print("keine package-lock.json gefunden, nichts geprüft")
        if args.mark_issues and checks_on and not gaps:  # Lockfile entfernt: Entwarnung möglich
            gaps += mark_repos(api, token, {}, complete, args.label, covered, meta, bad, args.osv)
        sys.exit(3 if gaps else 2)

    scopes = tuple(s.rstrip("/") + "/" for s in args.exclude_scope)
    osv_pairs = {(n, v) for n, v in all_pairs if not (scopes and n.startswith(scopes))}
    osv_ok = True
    try:
        osv_hits = osv_check(osv_pairs) if args.osv and osv_pairs else {}
    except Exception as exc:  # OSV nicht erreichbar: Liste gilt weiter, aber keine Entwarnung
        print(f"OSV nicht erreichbar: {exc}", file=sys.stderr)
        gaps.append("OSV nicht erreichbar")
        osv_hits, osv_ok = {}, False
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
        clean = complete - set(hits) if (checks_on and osv_ok) else set()
        gaps += mark_repos(api, token, hits, clean, args.label, covered, meta, bad, args.osv)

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
