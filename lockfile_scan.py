#!/usr/bin/env python3
"""Prüft npm-Lockfiles (package-lock.json, npm-shrinkwrap.json) auf kompromittierte oder verwundbare Paketversionen.

Quellen der Lockfiles:
  - ein lokaler Ordner (alle package-lock.json und npm-shrinkwrap.json darunter), oder
  - alle Repositories einer GitHub-Organisation (oder eines Kontos) über die REST-API, ohne Klonen
    (github.com oder GitHub Enterprise Server über --api-url). Geprüft wird der Default-Branch,
    mit --branch zusätzlich weitere Branches, etwa die, aus denen deployt wird.

Kennzeichnen (--mark-issues): Bei Treffern legt der Scan im betroffenen Repository ein Issue mit
Label und Paketliste an oder aktualisiert es. Ein eigenes Issue erkennt er an einer unsichtbaren
Markierung in der ersten Zeile, die jeden gemeldeten Treffer je Quelle enthält. Ein Treffer verschwindet aus dem
Issue, wenn ein Lauf das Repository ohne Lücke gelesen und den Branch geprüft hat und dann entweder
die Version weder in diesem Lockfile noch, etwa nach einem Umzug, in einem anderen Lockfile des Branches
ohne eigene Trefferzeile steht, oder dieselbe Quelle aktiv war (Version noch in der
Eingabe per --bad oder OSV mit gleichem Filter) und nichts mehr fand. Eine Version, die nur per --bad mitgegeben
wurde, bleibt so lange stehen, bis sie aus den Lockfiles des Branches verschwunden ist. Sind alle Treffer weg,
schließt der Scan das Issue. Wer die Markierung von Hand an den Anfang eines
anderen Issues kopiert, macht es zu einem Scanner-Issue. Das Token braucht Schreibrecht auf Issues.

Meldung (--webhook oder ALERT_WEBHOOK): Standard ist eine Adaptive Card für einen
Teams-Workflows-Webhook. Die alten Teams-Connectors hat Microsoft im Mai 2026 abgeschaltet,
die Webhook-URL muss also aus einem Workflow im Kanal stammen. Mit --webhook-format text geht
{"text": ...} raus, etwa für Slack, Google Chat oder die Teams-Vorlage "Send webhook alerts to a channel".

Trefferzeilen im Organisationsscan nennen den Ort als repo@branch:pfad. Geprüft werden package-lock.json und
npm-shrinkwrap.json, Lockfiles unter einem Ordner node_modules nicht. Wer auf yarn oder pnpm wechselt, fällt aus der
Prüfung. Liegt nach dem Wegfall des npm-Lockfiles yarn.lock, pnpm-lock.yaml oder bun.lock im Branch, bleibt ein
offenes Issue stehen und ist von Hand zu klären.

Am Ende steht immer eine Zeile ERGEBNIS mit der Zahl der Treffer und Lücken, davor alle Lücken als LÜCKE.

Quelle in Trefferzeilen und Issues: "Meldung" für Versionen, die per --bad, --bad-file oder --bad-url mitgegeben
wurden (etwa aus einer Sicherheitsmeldung), sonst die OSV-Kennung. Ältere Issues mit der Quelle "Liste" liest der
Scan als "Meldung".

Prüfungen:
  - gegen eine Liste bekannter Versionen (--bad name@version, --bad-file oder --bad-url mit der
    zentralen Liste; ist --bad-url nicht erreichbar, läuft der Scan weiter und meldet eine Lücke)
  - gegen OSV (--osv): enthält auch die OpenSSF-Liste schadhafter Pakete (MAL-...)

Beispiele:
  python3 lockfile_scan.py --dir ./repos --bad mbt@1.2.48 --osv
  GITHUB_TOKEN=... python3 lockfile_scan.py --github-org meine-org --osv
  GITHUB_TOKEN=... python3 lockfile_scan.py --github-org sap-team \\
      --api-url https://github.example.com/api/v3 --osv --webhook "$WEBHOOK_URL"
  GITHUB_TOKEN=... python3 lockfile_scan.py --github-org meine-org --branch release \\
      --bad-url https://example.com/bad-packages.txt --osv --only-malware --mark-issues

Exit-Codes: 0 keine Treffer, 1 Treffer, 2 nichts geprüft (Pfad fehlt, keine Lockfiles),
3 unvollständig (Repositories übersprungen, Dateiliste gekürzt, Limit erreicht, Liste oder OSV
nicht erreichbar, Issue nicht geschrieben). Treffer haben Vorrang vor Lücken.
So schlägt ein geplanter Job bei Treffern und bei Lücken fehl.
"""
import argparse
import json
import re
import os
import pathlib
import sys
import urllib.error
import urllib.parse
import urllib.request


LOCK_NAMES = ("package-lock.json", "npm-shrinkwrap.json")
FOREIGN_LOCKS = ("yarn.lock", "pnpm-lock.yaml", "bun.lock", "bun.lockb")


def is_lock_path(path):
    """npm-Lockfile, nicht unter einem Ordner node_modules (exaktes Pfadsegment)."""
    parts = path.split("/")
    return parts[-1] in LOCK_NAMES and "node_modules" not in parts[:-1]


def packages_from_lock(data):
    pk, deps = (data.get("packages"), data.get("dependencies")) if isinstance(data, dict) else (None, None)
    if not isinstance(data, dict) or "lockfileVersion" not in data or (pk is None and deps is None) \
            or ("packages" in data and not isinstance(pk, dict)) \
            or ("dependencies" in data and not isinstance(deps, dict)):
        raise ValueError("kein package-lock.json-Format")
    found = set()
    for key, meta in (data.get("packages") or {}).items():  # lockfileVersion 2 und 3
        if key and "version" in meta:
            found.add((meta.get("name") or key.split("node_modules/")[-1], meta["version"]))

    def walk(deps):  # lockfileVersion 1, Aliase stehen dort als "npm:paket@version"
        for name, meta in (deps or {}).items():
            version = meta.get("version")
            if isinstance(version, str) and version.startswith("npm:") and "@" in version[5:]:
                name, _, version = version[4:].rpartition("@")
            if version:
                found.add((name, version))
            walk(meta.get("dependencies"))

    if "packages" not in data:
        walk(data.get("dependencies"))
    return found


class SameOriginRedirect(urllib.request.HTTPRedirectHandler):
    """Folgt Weiterleitungen, gibt das Token aber nicht an einen anderen Host weiter."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        new = super().redirect_request(req, fp, code, msg, headers, newurl)
        old, nxt = urllib.parse.urlsplit(req.full_url), urllib.parse.urlsplit(newurl)
        if new is not None and (nxt.scheme, nxt.netloc) != (old.scheme, old.netloc):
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
    inventory, gaps, complete, covered, foreign = {}, [], set(), {}, set()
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
            if not isinstance(tree.get("tree"), list):
                gaps.append(f"Dateiliste fehlt: {name}@{branch}")
                repo_ok = False
                continue
            branch_ok = not tree.get("truncated")
            if not branch_ok:  # sichtbare Lockfiles trotzdem prüfen, das Repo bleibt unvollständig
                gaps.append(f"Dateiliste gekürzt: {name}@{branch}")
                repo_ok = False
            for item in tree.get("tree", []):
                path = item["path"]
                parts = path.split("/")
                if item.get("type") == "blob" and parts[-1] in FOREIGN_LOCKS and "node_modules" not in parts[:-1]:
                    foreign.add((name, branch))
                if item.get("type") == "blob" and is_lock_path(path):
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
    return inventory, len(targets), gaps, complete, covered, meta, foreign


ISSUE_TITLE = "Schadpaket in package-lock.json"
MARKER = "<!-- lockfile-scan "


def read_rows(issue):
    """Treffer aus der Markierung eines Scanner-Issues. None ohne gültige Markierung in der ersten Zeile."""
    body = issue.get("body") or ""
    if not body.startswith(MARKER):  # nur exakt am Anfang, nicht eingerückt oder zitiert
        return None
    try:
        state = json.loads(body[len(MARKER):body.index("-->")])
    except ValueError:
        return None
    rows = state.get("rows") if isinstance(state, dict) else None
    if not isinstance(rows, list) or not rows:
        return None
    for r in rows:
        if not (isinstance(r, list) and len(r) == 4 and all(isinstance(x, str) and x for x in r)
                and "@" in r[2][1:] and (r[3] in ("Meldung", "Liste") or re.fullmatch(r"OSV [A-Za-z0-9._-]+", r[3]))):
            return None
    return [tuple(r[:3]) + ("Meldung" if r[3] == "Liste" else r[3],) for r in rows]


def detects(row, ctx):
    """Würde dieser Lauf genau diese Quelle des Treffers wieder finden, wenn er noch da wäre?"""
    _, _, pkg, source = row
    name, _, version = pkg.rpartition("@")
    if source == "Meldung":
        return (name, version) in ctx["bad"]
    advisory = source[4:]
    return (ctx["osv"] and not (ctx["scopes"] and name.startswith(ctx["scopes"]))
            and (not ctx["only_malware"] or advisory.startswith("MAL-")))


def at_path(repo, row, ctx):
    """Steht die Version noch in genau diesem Lockfile? Nur aussagekräftig, wenn der Branch geprüft wurde."""
    branch, path, pkg, _ = row
    name, _, version = pkg.rpartition("@")
    return (name, version) in ctx["inventory"].get((repo, branch, path), set())


def moved_to(repo, row, ctx, tracked=frozenset()):
    """Andere Lockfiles desselben Branches mit dieser Version, für die es keine bleibende Trefferzeile mit derselben
    Quelle gibt, etwa nach einem Umzug des Lockfiles. Eine Zeile einer anderen Quelle am neuen Ort genügt nicht,
    sonst ginge die Eingabe aus einer Meldung verloren, sobald OSV die Version später zurückzieht."""
    branch, path, pkg, source = row
    name, _, version = pkg.rpartition("@")
    return [p for p, pkgs in ctx["by_branch"].get((repo, branch), ())
            if p != path and (name, version) in pkgs and (branch, p, pkg, source) not in tracked]


def gone(repo, row, ctx):
    """Ist das Lockfile dieser Trefferzeile im Branch ganz verschwunden?"""
    branch, path, _, _ = row
    return path not in [p for p, _ in ctx["by_branch"].get((repo, branch), ())]


def why_open(row, covered, ctx, repo=None):
    branch, _, pkg, source = row
    if branch not in covered:
        return f"Branch {branch} nicht geprüft"
    if repo and gone(repo, row, ctx) and (repo, branch) in ctx.get("foreign", ()) and not moved_to(repo, row, ctx):
        return f"Lockfile weg, im Branch {branch} liegt ein anderer Paketmanager, von Hand prüfen"
    if repo and not at_path(repo, row, ctx):
        others = moved_to(repo, row, ctx)
        if others:
            return f"{pkg} steht jetzt in {', '.join(sorted(others))}"
    if source == "Meldung":
        return f"{pkg} noch im Lockfile, in diesem Lauf nicht per --bad mitgegeben"
    if not ctx["osv"]:
        return f"{pkg} noch im Lockfile, OSV in diesem Lauf nicht aktiv oder nicht erreichbar"
    return f"{pkg} noch im Lockfile, {source} nicht mit demselben Filter geprüft"


def issue_body(rows, kept):
    lines = [MARKER + json.dumps({"rows": [list(r) for r in rows]}) + " -->",
             "Der Lockfile-Scan hat in diesem Repository bekannte Schadpakete gefunden.", "",
             "| Branch | Lockfile | Paket | Quelle |", "|---|---|---|---|"]
    groups = {}
    for r in rows:
        groups.setdefault(r[:3], []).append(r[3] + (" (früherer Lauf)" if r in kept else ""))
    lines += [f"| {b} | {p} | {pkg} | {'; '.join(src)} |" for (b, p, pkg), src in sorted(groups.items())]
    lines += ["", "Was zu tun ist: betroffene Version anheben, Lockfile neu erzeugen, Build neu starten. "
              "Wurde die Version schon installiert, die Maßnahmen aus der Meldung umsetzen.", "",
              "Der Scan schließt dieses Issue selbst, sobald ein vollständiger Lauf auf denselben Branches die "
              "Versionen nicht mehr in den Lockfiles findet oder mit denselben Quellen nicht mehr meldet."]
    if kept:
        lines += ["", "Quellen mit „früherer Lauf“ hat der letzte Scan nicht erneut geprüft, etwa weil der Branch "
                  "nicht dabei war oder die Version nur von Hand mitgegeben wurde. Sie bleiben stehen, bis die "
                  "Version aus den Lockfiles des Branches verschwunden ist oder ein Lauf sie wieder prüft."]
    return "\n".join(lines)


def scanner_issues(api, token, repo, label):
    """Offene Issues dieses Scanners (gültige Markierung), älteste zuerst, alle Seiten."""
    items = paged(f"{api}/repos/{repo}/issues?state=open&labels={urllib.parse.quote(label)}&sort=created&direction=asc",
                  token)
    return [i for i in items if "pull_request" not in i and read_rows(i) is not None]


def ensure_label(api, token, repo, label):
    try:
        http_json(f"{api}/repos/{repo}/labels/{urllib.parse.quote(label)}", token)
    except urllib.error.HTTPError as exc:
        if exc.code != 404:
            raise
        http_send(f"{api}/repos/{repo}/labels", token, "POST",
                  {"name": label, "color": "b60205", "description": "Bekanntes Schadpaket in einem Lockfile"})


def mark_repos(api, token, hits, complete, label, covered, meta, ctx):
    """hits: {repo: [(branch, pfad, paket, quelle)]}. Betrachtet Repos mit Treffern und vollständig gelesene Repos.
    Ein Treffer aus einem früheren Lauf bleibt im Issue, bis dieser Lauf das Repo vollständig gelesen und den Branch
    geprüft hat und die Version aus den Lockfiles des Branches verschwunden ist oder dieselbe Quelle sie nicht mehr
    findet."""
    problems = []
    for repo in sorted(set(hits) | set(complete)):
        current = sorted(set(hits.get(repo, [])))
        info = meta.get(repo, {})
        if info.get("archived") or info.get("has_issues") is False:
            if current:
                print(f"nicht markiert {repo}: archiviert oder Issues abgeschaltet", file=sys.stderr)
                problems.append(f"nicht markiert: {repo}")
            continue
        try:
            found = scanner_issues(api, token, repo, label)
            issue = found[0] if found else None
            old = read_rows(issue) if issue else []
            seen = set(current)
            cov = covered.get(repo, set())
            if repo in complete:
                cand = {r for r in old if r not in seen}
                # bleibt sicher: Branch nicht geprüft, oder Version noch am Pfad und Quelle nicht aktiv
                sure = {r for r in cand if not (r[0] in cov and (detects(r, ctx) or not at_path(repo, r, ctx)))}
                tracked = frozenset(current) | frozenset(sure)
                # am Pfad verschwunden, Quelle nicht aktiv, aber in einem anderen Lockfile ohne Trefferzeile: bleibt
                moved = {r for r in cand - sure if r[0] in cov and not detects(r, ctx)
                         and not at_path(repo, r, ctx) and moved_to(repo, r, ctx, tracked)}
                # Lockfile weg, im Branch liegt jetzt yarn.lock oder pnpm-lock.yaml: von Hand prüfen, nicht schließen
                switched = {r for r in cand - sure - moved if r[0] in cov and gone(repo, r, ctx)
                            and (repo, r[0]) in ctx.get("foreign", ())}
                kept = sorted(sure | moved | switched)
            else:  # Repo nicht vollständig gelesen: alte Treffer bleiben stehen
                kept = sorted({r for r in old if r not in seen})
            rows = sorted(set(current) | set(kept))
            if not rows:
                if issue:
                    http_send(f"{api}/repos/{repo}/issues/{issue['number']}/comments", token, "POST",
                              {"body": "Der Lockfile-Scan findet keine Treffer mehr in den Lockfiles dieses Repositories: "
                                       "Die Versionen stehen nicht mehr darin oder die Quellen melden sie nicht mehr. "
                                       "Issue wird geschlossen. Ob der Fall erledigt ist, prüft das CoE."})
                    http_send(f"{api}/repos/{repo}/issues/{issue['number']}", token, "PATCH", {"state": "closed"})
                    print(f"ENTWARNUNG  {repo}  Issue #{issue['number']} geschlossen")
                continue
            body = issue_body(rows, set(kept))
            if issue is None:
                ensure_label(api, token, repo, label)
                issue = http_send(f"{api}/repos/{repo}/issues", token, "POST",
                                  {"title": ISSUE_TITLE, "body": body, "labels": [label]})
                print(f"MARKIERT  {repo}  Issue #{issue['number']} angelegt: {issue.get('html_url', '')}")
                continue
            changed = (issue.get("body") or "").strip() != body.strip()
            if changed:
                http_send(f"{api}/repos/{repo}/issues/{issue['number']}", token, "PATCH", {"body": body})
            if current:
                print(f"MARKIERT  {repo}  Issue #{issue['number']} {'aktualisiert' if changed else 'unverändert'}")
            else:
                reasons = sorted({why_open(r, cov, ctx, repo) for r in kept})
                print(f"OFFEN  {repo}  Issue #{issue['number']} bleibt offen ({'; '.join(reasons)})")
        except Exception as exc:  # keine Rechte, Issues abgeschaltet
            print(f"nicht markiert {repo}: {exc}", file=sys.stderr)
            problems.append(f"nicht markiert: {repo}")
    return problems


def locks_from_dir(root):
    if not pathlib.Path(root).is_dir():
        print(f"Ordner nicht gefunden: {root}", file=sys.stderr)
        sys.exit(2)
    inventory, gaps = {}, []
    for lock in sorted(l for n in LOCK_NAMES for l in pathlib.Path(root).rglob(n)):
        if "node_modules" not in lock.parts[:-1]:
            try:
                inventory[str(lock)] = packages_from_lock(json.loads(lock.read_text()))
            except (OSError, ValueError) as exc:  # kein gültiges JSON oder kein Lockfile
                print(f"nicht gelesen {lock}: {exc}", file=sys.stderr)
                gaps.append(f"nicht gelesen: {lock}")
    return inventory, gaps


def osv_check(pairs):
    """Liefert (Treffer, Grund für Unvollständigkeit oder None)."""
    pairs, hits, incomplete = sorted(pairs), {}, None
    for i in range(0, len(pairs), 500):
        chunk = pairs[i:i + 500]
        body = {"queries": [{"package": {"name": n, "ecosystem": "npm"}, "version": v} for n, v in chunk]}
        req = urllib.request.Request(os.environ.get("OSV_URL", "https://api.osv.dev/v1/querybatch"),
                                     data=json.dumps(body).encode(),
                                     headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=60) as resp:
            results = json.load(resp).get("results")
        if not isinstance(results, list) or len(results) != len(chunk):
            raise ValueError("OSV-Antwort unvollständig")
        if any(isinstance(r, dict) and r.get("next_page_token") for r in results):
            incomplete = "OSV-Antwort hat weitere Seiten"
        for (n, v), res in zip(chunk, results):
            ids = [x["id"] for x in res.get("vulns", [])]
            if ids:
                hits[(n, v)] = ids
    return hits, incomplete


def parse_list(text):
    """Liefert (Einträge, ungültige Zeilen) aus einer Liste mit einer Zeile je name@version."""
    entries, invalid = set(), []
    for line in text.splitlines():
        item = line.split("#", 1)[0].strip()
        if not item:
            continue
        name, sep, version = item.rpartition("@")
        if sep and name and version:
            entries.add((name, version))
        else:
            invalid.append(item)
    return entries, invalid


def webhook_payload(text, fmt):
    """Teams-Meldungen laufen seit Mai 2026 über Workflows-Webhooks, Microsoft nennt dafür Adaptive Cards und Text."""
    if fmt == "text":
        return {"text": text}
    first, *rest = text.split("\n")
    body = [{"type": "TextBlock", "text": first, "weight": "Bolder", "wrap": True}]
    body += [{"type": "TextBlock", "text": line, "wrap": True, "fontType": "Monospace", "spacing": "None"}
             for line in rest]
    return {"type": "message", "attachments": [{
        "contentType": "application/vnd.microsoft.card.adaptive", "contentUrl": None,
        "content": {"$schema": "http://adaptivecards.io/schemas/adaptive-card.json", "type": "AdaptiveCard",
                    "version": "1.4", "body": body}}]}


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
    ap.add_argument("--bad-file", help="Textdatei mit einer Zeile je name@version, # für Kommentare")
    ap.add_argument("--bad-url", help="zentrale Liste im selben Format, etwa die Raw-URL von bad-packages.txt. "
                                      "Ist sie nicht erreichbar, läuft der Scan weiter und meldet eine Lücke")
    ap.add_argument("--osv", action="store_true")
    ap.add_argument("--only-malware", action="store_true", help="aus OSV nur MAL-Einträge melden")
    ap.add_argument("--exclude-scope", action="append", default=[],
                    help="Scope wie @firma, dessen Pakete nicht an OSV gehen (nur Liste), mehrfach möglich")
    ap.add_argument("--webhook", default=os.environ.get("ALERT_WEBHOOK"),
                    help="URL für eine kurze Nachricht bei Treffern, sonst aus ALERT_WEBHOOK")
    ap.add_argument("--webhook-format", choices=["teams", "text"], default="teams",
                    help="teams: Adaptive Card für einen Teams-Workflows-Webhook, text: {\"text\": …} etwa für Slack")
    args = ap.parse_args()

    gaps, complete, covered, meta = [], set(), {}, {}
    bad = set()
    for item in args.bad:
        entries, invalid = parse_list(item)
        if invalid or not entries:
            ap.error(f"--bad erwartet name@version, nicht: {item}")
        bad |= entries
    if args.bad_file:
        try:
            entries, invalid = parse_list(pathlib.Path(args.bad_file).read_text())
        except (OSError, UnicodeDecodeError) as exc:
            ap.error(f"Liste nicht lesbar: {exc}")
        if invalid:
            ap.error(f"Liste {args.bad_file} enthält ungültige Zeilen: {', '.join(invalid[:3])}")
        print(f"Liste geladen: {len(entries)} Einträge")
        if not entries:
            gaps.append(f"Liste leer: {args.bad_file}")
        bad |= entries
    if args.bad_url is not None and not args.bad_url.strip():
        print("Liste nicht geladen: keine URL angegeben", file=sys.stderr)
        gaps.append("Liste nicht geladen")
    elif args.bad_url:
        try:
            with OPENER.open(urllib.request.Request(args.bad_url, headers={"User-Agent": "lockfile-scan"}),
                             timeout=30) as resp:
                entries, invalid = parse_list(resp.read().decode())
            if invalid:
                raise ValueError(f"ungültige Zeilen, etwa {invalid[0][:40]}")
            print(f"Liste geladen: {len(entries)} Einträge")
            if not entries:
                gaps.append("Liste leer")
            bad |= entries
        except Exception as exc:  # Liste fehlt: OSV läuft weiter, Listentreffer schließen nur, wenn die Version weg ist
            print(f"Liste nicht geladen: {exc}", file=sys.stderr)
            gaps.append("Liste nicht geladen")
    if (args.mark_issues or args.branch or args.repo) and not args.github_org:
        ap.error("--repo, --branch und --mark-issues gehen nur mit --github-org")
    token, api = os.environ.get("GITHUB_TOKEN"), args.api_url.rstrip("/")
    local = urllib.parse.urlsplit(args.api_url).hostname in ("localhost", "127.0.0.1")
    if not (args.api_url.startswith("https://") or local):
        ap.error("--api-url muss mit https:// beginnen")
    if args.mark_issues and not token:
        ap.error("--mark-issues braucht GITHUB_TOKEN mit Schreibrecht auf Issues")
    if args.github_org:
        try:
            inventory, n_repos, scan_gaps, complete, covered, meta, foreign = locks_from_github(
                args.github_org, api, token, args.limit, args.branch, args.repo)
        except Exception as exc:  # Liste der Repositories nicht lesbar, keine Rechte
            print(f"Repositories nicht lesbar: {exc}", file=sys.stderr)
            print("LÜCKE  Repositories nicht lesbar")
            print(f"ERGEBNIS  0 Treffer, {len(gaps) + 1} Lücken, Lauf wiederholen")
            sys.exit(3)
        printed = (len(gaps), len(gaps) + len(scan_gaps))  # diese Lücken stehen gleich als LÜCKE im Log
        gaps += scan_gaps
        scope = "Default-Branch" + ("".join(f", {b}" for b in args.branch) if args.branch else "")
        print(f"{n_repos} Repositories gelesen ({scope}), {len(scan_gaps)} Lücken")
        print("GELESEN  " + ", ".join(sorted(meta)) if meta else "GELESEN  keine")
        for gap in scan_gaps:
            print(f"LÜCKE  {gap}")
    else:
        inventory, dir_gaps = locks_from_dir(args.dir)
        gaps += dir_gaps
    all_pairs = set().union(*inventory.values()) if inventory else set()
    print(f"{len(inventory)} Lockfiles, {len(all_pairs)} verschiedene Paketversionen")

    scopes = tuple(s.rstrip("/") + "/" for s in args.exclude_scope)
    osv_pairs = {(n, v) for n, v in all_pairs if not (scopes and n.startswith(scopes))}
    osv_ok = True
    try:
        osv_hits, incomplete = osv_check(osv_pairs) if args.osv and osv_pairs else ({}, None)
        if incomplete:  # bekannte Funde gelten, OSV-Treffer schließen nur, wenn die Version weg ist
            print(f"OSV unvollständig: {incomplete}", file=sys.stderr)
            gaps.append(incomplete)
            osv_ok = False
    except Exception as exc:  # OSV nicht erreichbar: Liste gilt weiter, OSV-Treffer schließen nur, wenn die Version weg ist
        print(f"OSV nicht erreichbar: {exc}", file=sys.stderr)
        gaps.append("OSV nicht erreichbar")
        osv_hits, osv_ok = {}, False
    if args.only_malware:
        osv_hits = {k: [i for i in v if i.startswith("MAL-")] for k, v in osv_hits.items()}
        osv_hits = {k: v for k, v in osv_hits.items() if v}

    lines, hits = [], {}
    for lock, pairs in sorted(inventory.items()):
        for n, v in sorted(pairs):
            reasons = (["Meldung"] if (n, v) in bad else []) + \
                      (["OSV " + ", ".join(osv_hits[(n, v)])] if (n, v) in osv_hits else [])
            if reasons:
                if isinstance(lock, tuple):
                    repo, branch, path = lock
                    where = f"{repo}@{branch}:{path}"
                    sources = (["Meldung"] if (n, v) in bad else []) + [f"OSV {i}" for i in osv_hits.get((n, v), [])]
                    hits.setdefault(repo, []).extend((branch, path, f"{n}@{v}", src) for src in sources)
                else:
                    where = lock
                lines.append(f"TREFFER  {where}  {n}@{v}  ({'; '.join(reasons)})")
    if not inventory:
        print("keine package-lock.json oder npm-shrinkwrap.json gefunden, nichts geprüft")
    else:
        print("\n".join(lines) if lines else "keine Treffer")

    if args.mark_issues:
        by_branch = {}
        for key, pkgs in inventory.items():
            if isinstance(key, tuple):
                by_branch.setdefault(key[:2], []).append((key[2], pkgs))
        ctx = {"bad": bad, "osv": args.osv and osv_ok, "only_malware": args.only_malware, "scopes": scopes,
               "inventory": inventory, "by_branch": by_branch, "foreign": foreign}
        gaps += mark_repos(api, token, hits, complete, args.label, covered, meta, ctx)

    if lines and args.webhook:
        text = f"{len(lines)} Treffer in npm-Lockfiles\n" + "\n".join(lines[:50])
        req = urllib.request.Request(args.webhook, data=json.dumps(webhook_payload(text, args.webhook_format)).encode(),
                                     headers={"Content-Type": "application/json"})
        try:
            urllib.request.urlopen(req, timeout=30)
        except Exception as exc:  # Treffer stehen trotzdem im Log, der Job schlägt ohnehin fehl
            print(f"Webhook nicht zugestellt: {exc}", file=sys.stderr)
            gaps.append("Webhook nicht zugestellt")
    late = gaps[:printed[0]] + gaps[printed[1]:] if args.github_org else gaps
    for gap in late:  # Lücken, die erst nach der ersten Zusammenfassung entstanden sind
        print(f"LÜCKE  {gap}")
    print(f"ERGEBNIS  {len(lines)} Treffer, {len(gaps)} Lücken" + (", Lauf wiederholen" if gaps else ""))
    if lines:
        sys.exit(1)
    sys.exit(3 if gaps else (2 if not inventory else 0))


if __name__ == "__main__":
    main()
