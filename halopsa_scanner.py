#!/usr/bin/env python3
"""Detection-only triage for HaloPSA "Halo2Shell" (December 2026).

Grades CVE-2026-160777 (authentication bypass in /api/Tickets, CVSS 3.1
9.8, exploited on unpatched self-hosted instances per Halo and Huntress)
and CVE-2026-160778 (missing authorization in /api/kbarticle/vote, CVSS
4.0 9.2) per CVE, per channel and per deployment. Fixed builds are
2.250.115 (stable) and 2.264.9 (beta); every earlier stable or beta
version is affected. Never sends a ticket, vote, import flag, SQL or any
POST of any kind: operator version plus posture, an optional single
plain GET of the exact URL given, and a local IIS log hunt for the
three-request sequence Halo names.
"""
import argparse
import json
import re
import sys
import urllib.error
import urllib.request
from datetime import datetime

# cve, cvss31, cvss40, summary, precondition key (or None)
CVES = [
    ("CVE-2026-160777", 9.8, 9.3,
     "authentication bypass in /api/Tickets via the Slack import "
     "handling (CWE-288): an anonymous request is treated as a trusted "
     "import, then SQL as the HaloPSA database login, an administrator "
     "API application, admin password resets and ticket deletion; the "
     "public Halo2Shell chain continues to code execution on the "
     "Windows host", None),
    ("CVE-2026-160778", 8.1, 9.2,
     "missing authorization in the anonymous /api/kbarticle/vote "
     "endpoint (CWE-862): a ticket created from negative knowledge "
     "base feedback processes additional actions without permission "
     "checks, on instances with the required feedback configuration",
     "kb_feedback"),
]
STABLE_FIXED = (2, 250, 115)
BETA_RANGE_START = (2, 251, 0)
BETA_FIXED = (2, 264, 9)
# Halo's published indicators. A match is a lead; no match is not proof.
LOG_MARKERS = [
    "/Attachments/SentItems/",
    "Halo2Shell",
    "bulkresponse=true",
    "HALOPSA-OP-",
    "HALOPSA operator temporary API key",
    "RAVEN-WKHTML-",
    "halopsa-lab.invalid",
    "===OUTER_PRIVESC_DONE===",
    "213.218.161.200",
    "95.139.171.96",
    "69.8.133.250",
    "103.77.192.145",
]
SEQUENCE = ["/api/tickets", "/api/emailstore", "/api/emailtemplate/preview"]
BROWSER_HINTS = ("mozilla", "chrome", "safari", "firefox", "edg/")


def parse_version(text):
    if not text:
        return None
    m = re.search(r"(\d+)\.(\d+)(?:\.(\d+))?", str(text))
    if not m:
        return None
    return tuple(int(g) if g else 0 for g in m.groups())


def version_state(version, channel):
    """Return 'fixed', 'vulnerable' or 'review' for a channel.

    The channel decides the floor: a beta build must never be graded on
    the stable floor or the other way round, and an unstated channel in
    the ambiguous zone grades review, never clean.
    """
    if channel == "stable":
        if version < STABLE_FIXED:
            return "vulnerable"
        if version >= BETA_RANGE_START:
            # 2.251.0+ is the beta line in the CVE records; a "stable"
            # claim there means the channel is probably wrong.
            return "review"
        return "fixed"
    if channel == "beta":
        return "fixed" if version >= BETA_FIXED else "vulnerable"
    # channel unknown
    if version < STABLE_FIXED:
        return "vulnerable"
    if version >= BETA_FIXED:
        return "fixed"
    return "review"


def grade_one(cve, precondition, state, deployment, posture):
    if deployment == "hosted":
        return "NOT_EXPOSED", ("Halo patched all hosted instances by "
                               "2026-12-28 06:25 UTC; nothing to install, "
                               "still check for missing tickets")
    if state == "fixed":
        return "PATCHED", "fixed version for its channel installed"
    if state == "review":
        return "REVIEW_REQUIRED", ("channel unconfirmed or mismatched: "
                                   "stable fixes at 2.250.115, beta at "
                                   "2.264.9, never grade one on the "
                                   "other's floor")
    if precondition:
        val = posture.get(precondition, "unknown")
        if val == "no":
            return "NOT_EXPOSED", (f"precondition absent ({precondition}=no); "
                                   "not patched, the other CVE still counts")
        if val == "unknown":
            return "POSSIBLE", (f"affected version; precondition "
                                f"unconfirmed ({precondition})")
    return "VULNERABLE", "affected version, no login needed"


def assess(version_text, channel="unknown", deployment="unknown",
           posture=None):
    posture = posture or {}
    channel = (channel or "unknown").lower()
    deployment = (deployment or "unknown").lower()
    version = parse_version(version_text)
    if version is None and deployment != "hosted":
        return {"verdict": "UNKNOWN", "version": version_text,
                "channel": channel, "deployment": deployment,
                "findings": [],
                "notes": ["could not parse version; read it from "
                          "? > About in HaloPSA"]}
    state = version_state(version, channel) if version else "review"
    findings = []
    for cve, cvss31, cvss40, summary, pre in CVES:
        verdict, note = grade_one(cve, pre, state, deployment, posture)
        findings.append({"cve": cve, "cvss31": cvss31, "cvss40": cvss40,
                         "verdict": verdict, "summary": summary,
                         "note": note})
    notes = []
    if deployment == "unknown":
        notes.append("deployment unstated: hosted was patched by Halo, "
                     "self-hosted is on you; confirm which this is")
    if version and STABLE_FIXED <= version < BETA_FIXED \
            and channel in ("beta", "unknown"):
        notes.append("above the stable floor 2.250.115 is not enough on "
                     "the beta line: beta fixes at 2.264.9")
    verdicts = [f["verdict"] for f in findings]
    if deployment == "hosted":
        verdict = "NOT_EXPOSED" if posture.get("review") == "done" \
            else "REVIEW_REQUIRED"
        if verdict == "REVIEW_REQUIRED":
            notes.append("hosted and patched by Halo, but unauthenticated "
                         "functions were still disabled on 2026-12-28 and "
                         "ticket creation failed during the outage; check "
                         "for missing tickets before calling it done")
    elif "VULNERABLE" in verdicts:
        if posture.get("waf_block") == "yes":
            verdict = "MITIGATED"
            notes.append("WAF block on POST /api/tickets and "
                         "/api/kbarticle/vote is Halo's stopgap, never a "
                         "patch; install the fixed build")
        else:
            verdict = "VULNERABLE"
        if posture.get("internet") == "yes":
            notes.append("internet-reachable and unpatched: Halo says take "
                         "it offline, preserve IIS logs, SentItems and a "
                         "database backup, then patch and run the checks "
                         "before reconnecting")
        if posture.get("exposed_after_cutoff") == "yes":
            notes.append("publicly accessible while unpatched after "
                         "2026-12-28 08:00 UTC: Halo wants it offline "
                         "until patched and checked, even if it is "
                         "patched now")
        if posture.get("internet") == "no":
            notes.append("not internet-reachable lowers the risk, it does "
                         "not patch anything; internal reach still counts")
    elif "POSSIBLE" in verdicts:
        verdict = "POSSIBLE"
    elif state == "review" or "REVIEW_REQUIRED" in verdicts:
        verdict = "REVIEW_REQUIRED"
    elif state == "fixed":
        if posture.get("review") == "done":
            verdict = "PATCHED"
        else:
            verdict = "PATCHED_REVIEW_REQUIRED"
            notes.append("patched without Halo's compromise checks: "
                         "upgrading does not remove an attacker, an API "
                         "key, changed password or Windows account left "
                         "behind can still work")
        notes.append("review stored credentials too: HaloPSA holds "
                     "Microsoft 365, RMM and billing secrets, patching "
                     "alone does not close that")
    else:
        verdict = "UNKNOWN"
    if posture.get("db_sysadmin") == "yes" or \
            posture.get("xp_cmdshell") == "enabled":
        notes.append("database account has sysadmin or xp_cmdshell is "
                     "enabled: Halo recommends removing both, they widen "
                     "what the SQL stage can do")
    return {"verdict": verdict, "version": version_text,
            "channel": channel, "deployment": deployment,
            "findings": findings, "notes": notes}


def _parse_log_line(line):
    """Pull (when, ip, method, path, status, is_browser) from an IIS line."""
    low = line.lower()
    method = None
    path = None
    for step in SEQUENCE:
        idx = low.find(step)
        if idx != -1:
            path = step
            before = low[:idx]
            if "post" in before[-40:]:
                method = "POST"
            break
    if path is None:
        return None
    when = None
    m = re.match(r"(\d{4}-\d{2}-\d{2})[ T](\d{2}:\d{2}:\d{2})", line)
    if m:
        try:
            when = datetime.strptime(m.group(1) + " " + m.group(2),
                                     "%Y-%m-%d %H:%M:%S")
        except ValueError:
            when = None
    ips = re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", line)
    # Default W3C order puts the server IP first and the client IP
    # later; the sequence must group by client, not by server.
    client_ip = ips[1] if len(ips) > 1 else (ips[0] if ips else "?")
    status = None
    sm = re.search(r"\s(2\d\d)\s", line)
    if sm:
        status = int(sm.group(1))
    is_browser = any(h in low for h in BROWSER_HINTS)
    return {"when": when, "ip": client_ip,
            "method": method, "path": path, "status": status,
            "browser": is_browser}


def hunt_logs(path):
    """Marker hits plus Halo's three-request sequence, same client IP."""
    hits = []
    events = []
    with open(path, "r", errors="replace") as fh:
        for lineno, line in enumerate(fh, 1):
            for marker in LOG_MARKERS:
                if marker.lower() in line.lower():
                    hits.append({"line": lineno, "marker": marker,
                                 "text": line.strip()[:200]})
            ev = _parse_log_line(line)
            if ev and ev["method"] == "POST":
                ev["line"] = lineno
                events.append(ev)
    # Sequence: several Tickets POSTs, then EmailStore, then preview,
    # one address, non-browser, 2xx, inside ten minutes where timed.
    by_ip = {}
    for ev in events:
        by_ip.setdefault(ev["ip"], []).append(ev)
    for ip, evs in by_ip.items():
        steps = [e for e in evs if not e["browser"]
                 and (e["status"] is None or 200 <= e["status"] < 300)]
        tickets = [e for e in steps if e["path"] == SEQUENCE[0]]
        stores = [e for e in steps if e["path"] == SEQUENCE[1]]
        previews = [e for e in steps if e["path"] == SEQUENCE[2]]
        for prev in previews:
            prior_stores = [s for s in stores if s["line"] < prev["line"]]
            prior_tickets = [t for t in tickets
                             if prior_stores and t["line"] < prior_stores[0]["line"]]
            if not prior_stores or len(prior_tickets) < 2:
                continue
            first, last = prior_tickets[0], prev
            if first["when"] and last["when"]:
                span = (last["when"] - first["when"]).total_seconds()
                if span < 0 or span > 600:
                    continue
            hits.append({
                "line": prev["line"], "marker": "three-request sequence",
                "text": f"{ip}: {len(prior_tickets)}x POST /api/Tickets "
                        f"then POST /api/EmailStore then POST "
                        f"/api/EmailTemplate/preview, non-browser, 2xx"})
            break
    return hits


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def probe(url):
    """One plain GET of the exact URL given. No ticket, no vote, no POST."""
    opener = urllib.request.build_opener(_NoRedirect)
    req = urllib.request.Request(url, method="GET",
                                 headers={"User-Agent": "halopsa-scanner"})
    try:
        with opener.open(req, timeout=10) as resp:
            body = resp.read(65536).decode("utf-8", "replace")
            status, server = resp.status, resp.headers.get("Server", "")
    except urllib.error.HTTPError as exc:
        body = exc.read(65536).decode("utf-8", "replace")
        status = exc.code
        server = exc.headers.get("Server", "") if exc.headers else ""
    return {"url": url, "status": status, "server": server,
            "halo_marker": "halo" in body.lower(),
            "note": "presence only; grade from the version in ? > About, "
                    "not from this probe"}


EXIT = {"PATCHED": 0, "NOT_EXPOSED": 0, "VULNERABLE": 1}


def exit_code(verdict):
    return EXIT.get(verdict, 2)


def render(result):
    lines = [f"verdict: {result['verdict']}  version: {result['version']}  "
             f"channel: {result['channel']}  "
             f"deployment: {result['deployment']}"]
    for f in result["findings"]:
        lines.append(f"  {f['cve']}  CVSS3.1 {f['cvss31']} / "
                     f"CVSS4.0 {f['cvss40']}  {f['verdict']}  {f['note']}")
    for note in result["notes"]:
        lines.append(f"  note: {note}")
    return "\n".join(lines)


POSTURE_KEYS = ("internet", "waf_block", "kb_feedback",
                "exposed_after_cutoff", "review", "db_sysadmin",
                "xp_cmdshell")


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--version")
    p.add_argument("--channel", default="unknown",
                   choices=["stable", "beta", "unknown"])
    p.add_argument("--deployment", default="unknown",
                   choices=["self-hosted", "hosted", "unknown"])
    p.add_argument("--internet", default="unknown",
                   choices=["yes", "no", "unknown"])
    p.add_argument("--waf-block", default="unknown",
                   choices=["yes", "no", "unknown"])
    p.add_argument("--kb-feedback", default="unknown",
                   choices=["yes", "no", "unknown"])
    p.add_argument("--exposed-after-cutoff", default="unknown",
                   choices=["yes", "no", "unknown"])
    p.add_argument("--db-sysadmin", default="unknown",
                   choices=["yes", "no", "unknown"])
    p.add_argument("--xp-cmdshell", default="unknown",
                   choices=["enabled", "disabled", "unknown"])
    p.add_argument("--review", default="unknown",
                   choices=["done", "not-done", "unknown"])
    p.add_argument("--url")
    p.add_argument("--logs")
    p.add_argument("--inventory-json")
    p.add_argument("--list", action="store_true")
    p.add_argument("--json", action="store_true")
    args = p.parse_args(argv)

    if args.list:
        for cve, cvss31, cvss40, summary, _pre in CVES:
            print(f"{cve}  CVSS3.1 {cvss31} / CVSS4.0 {cvss40}  {summary}")
        print("fixed: 2.250.115 (stable), 2.264.9 (beta); every earlier "
              "stable or beta version affected; hosted patched by Halo "
              "2026-12-28 06:25 UTC")
        return 0

    if args.inventory_json:
        with open(args.inventory_json) as fh:
            fleet = json.load(fh)
        results = []
        for host in fleet:
            posture = {k: host[k] for k in POSTURE_KEYS if k in host}
            r = assess(host.get("version"), host.get("channel", "unknown"),
                       host.get("deployment", "unknown"), posture)
            r["name"] = host.get("name", "?")
            results.append(r)
        if args.json:
            print(json.dumps(results, indent=2))
        else:
            for r in results:
                print(f"[{r['name']}]")
                print(render(r))
        if any(r["verdict"] == "VULNERABLE" for r in results):
            return 1
        return max((exit_code(r["verdict"]) for r in results), default=0)

    if args.url and not args.version and args.deployment != "hosted":
        result = probe(args.url)
        print(json.dumps(result, indent=2) if args.json else
              f"{result['status']} {result['url']} halo_marker="
              f"{result['halo_marker']} server={result['server']!r}\n"
              f"note: {result['note']}")
        return 2

    if not args.version and not args.logs \
            and args.deployment != "hosted":
        p.print_usage(sys.stderr)
        return 3

    posture = {"internet": args.internet, "waf_block": args.waf_block,
               "kb_feedback": args.kb_feedback,
               "exposed_after_cutoff": args.exposed_after_cutoff,
               "review": args.review, "db_sysadmin": args.db_sysadmin,
               "xp_cmdshell": args.xp_cmdshell}
    code = 0
    if args.version or args.deployment == "hosted":
        result = assess(args.version, args.channel, args.deployment,
                        posture)
        if args.url:
            result["probe"] = probe(args.url)
        print(json.dumps(result, indent=2) if args.json else render(result))
        code = exit_code(result["verdict"])
    if args.logs:
        hits = hunt_logs(args.logs)
        if args.json and not args.version:
            print(json.dumps({"log_hits": hits}, indent=2))
        elif hits:
            for h in hits:
                print(f"log hit line {h['line']}: {h['marker']}")
        else:
            print("log hunt: no Halo2Shell markers or sequence found "
                  "(absence is not proof of no compromise)")
        if hits:
            code = 1
    return code


if __name__ == "__main__":
    sys.exit(main())
