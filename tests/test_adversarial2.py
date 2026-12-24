"""Adversarial round 2: concurrency, federation edge cases, leaks, UI.
Run: python3 tests/test_adversarial2.py
"""
import json
import os
import pathlib
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

APP = pathlib.Path(__file__).resolve().parent.parent / "app"
failures, findings = [], []


def check(name, cond, detail=""):
    if not cond:
        failures.append(f"{name}: {detail}")
    print(("PASS " if cond else "FAIL ") + name + (f" — {detail}" if detail and not cond else ""))


def note(t):
    findings.append(t)
    print("NOTE " + t)


def free_port():
    s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close(); return p


def start(port, domain, residents, extra=None):
    env = dict(os.environ, DATA=tempfile.mkdtemp(prefix=f"adv2-{domain}-"),
               POST_PORT=str(port), POST_TOKEN="tok", POST_DOMAIN=domain,
               RESIDENTS=",".join(residents), POST_MODE="allow")
    env.update(extra or {})
    p = subprocess.Popen([sys.executable, str(APP / "post_app.py")], env=env,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(100):
        try:
            urllib.request.urlopen(f"http://127.0.0.1:{port}/healthz", timeout=1).read()
            return p, env["DATA"]
        except Exception:
            time.sleep(0.1)
    p.kill(); raise RuntimeError("no start")


def req(port, method, path, headers=None, body=None, raw=None, form=None, timeout=15):
    h = dict(headers or {}); data = None
    if body is not None:
        data = json.dumps(body).encode(); h["Content-Type"] = "application/json"
    if form is not None:
        data = urllib.parse.urlencode(form).encode()
        h["Content-Type"] = "application/x-www-form-urlencoded"
    if raw is not None:
        data = raw; h["Content-Type"] = "application/json"
    r = urllib.request.Request(f"http://127.0.0.1:{port}{path}", data=data, headers=h, method=method)
    try:
        with urllib.request.urlopen(r, timeout=timeout) as resp:
            return resp.status, resp.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()
    except Exception as e:
        return 0, str(e)


PA, PB, PC = free_port(), free_port(), free_port()
pa, da = start(PA, "a.test", ["alice", "alice2"])
pb, db_ = start(PB, "b.test", ["bob"])
pc, dc = start(PC, "c.test", ["carol"])
try:
    ka = json.loads((pathlib.Path(da) / "keys.json").read_text())
    kb = json.loads((pathlib.Path(db_) / "keys.json").read_text())
    kc = json.loads((pathlib.Path(dc) / "keys.json").read_text())
    AH = {"X-Post-Key": ka["alice"]}
    A2H = {"X-Post-Key": ka["alice2"]}
    BH = {"X-Post-Key": kb["bob"]}
    CH = {"X-Post-Key": kc["carol"]}
    AA = {"X-Post-Token": "tok"}; AB = {"X-Post-Token": "tok"}; AC = {"X-Post-Token": "tok"}
    SEC_AB = "shared-secret-ab-1234567890"
    SEC_AC = "shared-secret-ac-1234567890"
    req(PA, "POST", "/api/admin/peer", AA, {"domain": "b.test", "base_url": f"http://127.0.0.1:{PB}", "secret": SEC_AB})
    req(PB, "POST", "/api/admin/peer", AB, {"domain": "a.test", "base_url": f"http://127.0.0.1:{PA}", "secret": SEC_AB})
    req(PA, "POST", "/api/admin/peer", AA, {"domain": "c.test", "base_url": f"http://127.0.0.1:{PC}", "secret": SEC_AC})
    req(PC, "POST", "/api/admin/peer", AC, {"domain": "a.test", "base_url": f"http://127.0.0.1:{PA}", "secret": SEC_AC})

    # ===== 1. claim race: N concurrent claims, exactly one wins
    req(PA, "POST", "/api/admin/address", AA, {"name": "team", "kind": "shared", "targets": ["alice", "alice2"]})
    req(PA, "POST", "/api/send", AH, {"to": "team", "subject": "race", "body": "x"})
    st, b = req(PA, "GET", "/api/inbox?unseen=1&mailbox=team", AH)
    mid = json.loads(b)["messages"][0]["id"]
    wins = []

    def claim(h):
        s, bb = req(PA, "POST", "/api/claim", h, {"id": mid})
        wins.append(s)
    ts = [threading.Thread(target=claim, args=(AH if i % 2 else A2H,)) for i in range(10)]
    [t.start() for t in ts]; [t.join() for t in ts]
    check("concurrent claims: exactly one 200", wins.count(200) == 1 and wins.count(409) == 9,
          f"200s={wins.count(200)} 409s={wins.count(409)}")
    if wins.count(200) != 1:
        note(f"claim race: {wins.count(200)} winners under 10 concurrent claims")

    # ===== 2. concurrent sends to the same recipient (no lost writes?)
    results = []

    def send(i):
        s, bb = req(PA, "POST", "/api/send", AH, {"to": "alice2", "subject": f"c{i}", "body": "x"})
        results.append(s)
    ts = [threading.Thread(target=send, args=(i,)) for i in range(15)]
    [t.start() for t in ts]; [t.join() for t in ts]
    st, b = req(PA, "GET", "/api/inbox?unseen=1", A2H)
    got = json.loads(b)["count"]
    check("15 concurrent sends all land", all(s == 200 for s in results) and got >= 15,
          f"statuses={set(results)} landed={got}")

    # ===== 3. three-way federation: A sends to B and C; C must not see B's mail
    req(PA, "POST", "/api/send", AH, {"to": "bob@b.test", "subject": "only-b", "body": "b"})
    req(PA, "POST", "/api/send", AH, {"to": "carol@c.test", "subject": "only-c", "body": "c"})
    st, b = req(PB, "GET", "/api/inbox?unseen=1", BH)
    bm = json.loads(b)["messages"]
    st, b = req(PC, "GET", "/api/inbox?unseen=1", CH)
    cm = json.loads(b)["messages"]
    check("B sees only its mail", [m["subject"] for m in bm] == ["only-b"], [m["subject"] for m in bm])
    check("C sees only its mail", [m["subject"] for m in cm] == ["only-c"], [m["subject"] for m in cm])

    # ===== 4. cross-domain recipient leak: A sends to bob@b.test but to a box on C?
    st, b = req(PA, "POST", "/api/send", AH, {"to": "carol@b.test", "body": "wrong domain"})
    check("recipient box@wrong-domain bounces", st in (403, 404, 409), f"{st} {b[:120]}")

    # ===== 5. forwarding address chain: A forward -> B forward -> alice; cycle?
    req(PA, "POST", "/api/admin/address", AA, {"name": "fwd1", "kind": "forward", "targets": ["fwd2"]})
    req(PA, "POST", "/api/admin/address", AA, {"name": "fwd2", "kind": "forward", "targets": ["fwd1"]})
    st, b = req(PA, "POST", "/api/send", AH, {"to": "fwd1", "body": "cycle"})
    check("forward cycle does not hang", st in (400, 403, 409, 500), f"{st} {b[:120]}")
    if st == 500:
        note("forward cycle returns 500 (unhandled) rather than a clean 4xx")
    # deep chain
    for i in range(20):
        req(PA, "POST", "/api/admin/address", AA, {"name": f"d{i}", "kind": "forward",
                                                  "targets": [f"d{i+1}" if i < 19 else "alice"]})
    st, b = req(PA, "POST", "/api/send", AH, {"to": "d0", "body": "deep"})
    check("20-deep forward chain resolves or errors cleanly", st in (200, 400, 403, 409), f"{st} {b[:120]}")
    if st == 200:
        note("20-deep forward chain resolves fine (depth cap may exist; check limit)")

    # ===== 6. relay with a to= that names an address (group/forward) rather than a box
    st, b = req(PA, "POST", "/api/admin/address", AA, {"name": "grp", "kind": "group", "targets": ["alice", "alice2"]})
    # A sends to grp@b.test? not a thing; but B relays to "grp" if B has that address
    req(PB, "POST", "/api/admin/address", AB, {"name": "grp", "kind": "group", "targets": ["bob"]})
    st, b = req(PA, "POST", "/api/send", AH, {"to": "grp@b.test", "body": "to group"})
    check("federated send to a group@domain works or cleanly refuses", st in (200, 400, 403, 404), f"{st} {b[:140]}")
    if st == 200:
        st2, b2 = req(PB, "GET", "/api/inbox?unseen=1", BH)
        check("group@domain delivered to member", any(m["body"] == "to group" for m in json.loads(b2)["messages"]), b2[:160])
    else:
        note("federated send to a named address (group@domain) is refused — remote names are not resolved")

    # ===== 7. intake provenance + spoofed fields
    req(PA, "POST", "/api/admin/box", AA, {"name": "pub", "public": True})
    st, b = req(PA, "POST", "/api/intake/pub", {}, {"name": "x", "email": "ceo@bank.test",
                                                    "body": "click", "from": "admin@a.test"})
    st2, b2 = req(PA, "GET", "/api/inbox?unseen=1", {"X-Post-Key": json.loads(
        req(PA, "POST", "/api/admin/box", AA, {"name": "pubowner"})[1]).get("key", "")})
    st3, b3 = req(PA, "GET", "/admin/messages?box=pub", {"Cookie": "post_admin=tok"})
    check("intake body cannot forge sender", "admin@a.test" not in b3 or "intake:" in b3,
          "intake page shows forged sender")

    # ===== 8. HTML/JS injection through a box name / subject into admin pages
    evil = "<img src=x onerror=alert(1)>"
    req(PA, "POST", "/api/send", AH, {"to": "alice", "subject": evil, "body": evil})
    st, b = req(PA, "GET", "/admin/messages?box=alice", {"Cookie": "post_admin=tok"})
    check("admin mail page escapes subject", evil not in b or "&lt;img" in b,
          "raw <img onerror> in admin html")
    st, b = req(PA, "GET", "/admin/box/alice", {"Cookie": "post_admin=tok"})
    check("admin box page escapes", evil not in b or "&lt;img" in b, "raw img in box page")

    # ===== 9. long-poll: does a second request block the server? (concurrency)
    st, b = req(PA, "GET", "/api/wake", AH)
    check("wake works while others idle", st == 200, st)

    # ===== 10. retention purge with per-address days (use a fresh address name)
    st, b = req(PA, "POST", "/api/admin/address", AA,
                {"name": "keepbox", "kind": "forward", "targets": ["alice"], "retention_days": 1})
    check("retention_days on forward address", st == 200, f"{st} {b[:100]}")

    # ===== 11. disabled box cannot be a forward target / group member?
    req(PA, "POST", "/api/admin/box", AA, {"name": "deadbox"})
    st, b = req(PA, "POST", "/admin/box/disable", {"Cookie": "post_admin=tok"},
                form={"name": "deadbox", "disabled": "1"})
    st, b = req(PA, "POST", "/api/send", AH, {"to": "deadbox", "body": "x"})
    check("send to disabled box bounces", st in (403, 404), f"{st} {b[:120]}")
    st, b = req(PA, "POST", "/api/admin/address", AA,
                {"name": "todead", "kind": "forward", "targets": ["deadbox"]})
    check("forward to disabled box accepted at create (or refused)", st in (200, 400, 409), f"{st} {b[:100]}")
    if st == 200:
        st2, b2 = req(PA, "POST", "/api/send", AH, {"to": "todead", "body": "x"})
        check("send through forward to disabled box bounces", st2 in (403, 404), f"{st2} {b2[:120]}")

    # ===== 12. peer request spoofing: file a request claiming to be a linked domain
    st, b = req(PA, "POST", "/api/peer/request", {},
                {"domain": "b.test", "base_url": "http://127.0.0.1:9", "contact": "x"})
    check("request from already-linked domain returns already-linked", st == 200 and "already" in b,
          f"{st} {b[:120]}")

    # ===== 13. admin: peer base_url SSRF-ish (admin-controlled, but check scheme)
    st, b = req(PA, "POST", "/api/admin/peer", AA,
                {"domain": "evil.test", "base_url": "file:///etc/passwd", "secret": "x" * 20})
    check("peer base_url must be http(s)", st == 400, f"{st} {b[:100]}")
    st, b = req(PA, "POST", "/api/admin/peer", AA,
                {"domain": "evil.test", "base_url": "http://127.0.0.1:1", "secret": "short"})
    check("peer secret must be 16+ chars", st == 400, f"{st} {b[:100]}")

    # ===== 14. header injection through subject into a header-ish path
    st, b = req(PA, "POST", "/api/send", AH,
                {"to": "alice", "subject": "a\r\nX-Injected: 1", "body": "x"})
    check("CRLF subject does not crash", st in (200, 400), f"{st} {b[:100]}")

    print("----")
    if findings:
        print("FINDINGS:")
        for f in findings:
            print("  - " + f)
    if failures:
        print(f"{len(failures)} FAILED")
        for f in failures:
            print("  " + f)
    else:
        print("ADVERSARIAL2 OK")
finally:
    pa.kill(); pb.kill(); pc.kill()
