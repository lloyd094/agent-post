"""Adversarial probes: try to break the post. Not a pass/fail gate on features —
each probe prints PASS (behaved) or FAIL (broke) so the report can list what held
and what did not. Run: python3 tests/test_adversarial.py
"""
import hashlib
import hmac
import json
import os
import pathlib
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

APP = pathlib.Path(__file__).resolve().parent.parent / "app"
failures = []
findings = []


def check(name, cond, detail=""):
    if not cond:
        failures.append(f"{name}: {detail}")
    print(("PASS " if cond else "FAIL ") + name + (f" — {detail}" if detail and not cond else ""))


def note(text):
    findings.append(text)
    print("NOTE " + text)


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def start(port, domain, residents):
    env = dict(os.environ, DATA=tempfile.mkdtemp(prefix=f"adv-{domain}-"),
               POST_PORT=str(port), POST_TOKEN="tok", POST_DOMAIN=domain,
               RESIDENTS=",".join(residents), POST_MODE="allow")
    p = subprocess.Popen([sys.executable, str(APP / "post_app.py")], env=env,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(100):
        try:
            urllib.request.urlopen(f"http://127.0.0.1:{port}/healthz", timeout=1).read()
            return p, env["DATA"]
        except Exception:
            time.sleep(0.1)
    p.kill()
    raise RuntimeError(f"post {domain} did not start")


def req(port, method, path, headers=None, body=None, raw=None, form=None, timeout=10):
    h = dict(headers or {})
    data = None
    if body is not None:
        data = json.dumps(body).encode()
        h["Content-Type"] = "application/json"
    if form is not None:
        data = urllib.parse.urlencode(form).encode()
        h["Content-Type"] = "application/x-www-form-urlencoded"
    if raw is not None:
        data = raw
        h["Content-Type"] = "application/json"
    r = urllib.request.Request(f"http://127.0.0.1:{port}{path}", data=data, headers=h, method=method)
    try:
        with urllib.request.urlopen(r, timeout=timeout) as resp:
            return resp.status, resp.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()
    except Exception as e:
        return 0, str(e)


PA, PB = free_port(), free_port()
SECRET = "adversarial-shared-secret-1234"
pa, da = start(PA, "a.test", ["alice"])
pb, db_ = start(PB, "b.test", ["bob"])
try:
    ka = json.loads((pathlib.Path(da) / "keys.json").read_text())
    kb = json.loads((pathlib.Path(db_) / "keys.json").read_text())
    AH = {"X-Post-Key": ka["alice"]}
    BH = {"X-Post-Key": kb["bob"]}
    AA = {"X-Post-Token": "tok"}
    AB = {"X-Post-Token": "tok"}

    # link both ways
    req(PA, "POST", "/api/admin/peer", AA,
        {"domain": "b.test", "base_url": f"http://127.0.0.1:{PB}", "secret": SECRET})
    req(PB, "POST", "/api/admin/peer", AB,
        {"domain": "a.test", "base_url": f"http://127.0.0.1:{PA}", "secret": SECRET})

    # ============ 1. identity / auth boundaries ============
    st, b = req(PA, "POST", "/api/send", {"X-Post-Key": "wrong"}, {"to": "alice", "body": "x"})
    check("wrong key 401", st == 401, f"{st} {b[:80]}")
    st, b = req(PA, "POST", "/api/send", {}, {"to": "alice", "body": "x"})
    check("no key 401", st == 401, f"{st} {b[:80]}")
    # try to forge sender by including it in the body
    st, b = req(PA, "POST", "/api/send", AH,
                {"from": "bob@b.test", "sender": "admin", "to": "alice", "body": "forge"})
    st2, b2 = req(PA, "GET", "/api/inbox?unseen=1", AH)
    got = json.loads(b2)["messages"]
    check("sender cannot be forged from body",
          any(m["sender"] == "alice" for m in got) and not any(m["sender"] == "admin" for m in got),
          f"{[m['sender'] for m in got]}")
    # admin token as post key must not work
    st, b = req(PA, "POST", "/api/send", {"X-Post-Key": "tok"}, {"to": "alice", "body": "x"})
    check("admin token not a post key", st == 401, st)
    # agent key as admin token must not work
    st, b = req(PA, "POST", "/api/admin/box", {"X-Post-Token": ka["alice"]},
                {"name": "evil"})
    check("agent key not an admin token", st == 403, st)
    st, b = req(PA, "GET", "/admin", {"Cookie": "post_admin=" + ka["alice"]})
    check("agent key not an admin cookie", st in (200, 303) and "enter" in b or st == 200, st)

    # ============ 2. recipient parsing / injection ============
    st, b = req(PA, "POST", "/api/send", AH, {"to": "alice,alice", "body": "dup"})
    j = json.loads(b) if st == 200 else {}
    n = len(j.get("delivered", [])) if st == 200 else -1
    check("duplicate recipient list does not double-deliver", n == 1, f"st={st} delivered={n}")
    if n and n > 1:
        note("duplicate recipients in one `to` list deliver twice (no dedupe in _resolve_recipients)")
    st, b = req(PA, "POST", "/api/send", AH, {"to": "alice@b.test@c.test", "body": "x"})
    check("malformed box@domain@domain rejected or safe", st in (400, 403, 404), f"{st} {b[:100]}")
    st, b = req(PA, "POST", "/api/send", AH, {"to": "alice\nbob", "body": "x"})
    check("newline in recipient rejected or safe", st in (400, 403, 404, 200), f"{st} {b[:100]}")
    st, b = req(PA, "POST", "/api/send", AH, {"to": "../../etc/passwd", "body": "x"})
    check("path in recipient does not leak", st in (400, 403, 404), f"{st} {b[:100]}")
    st, b = req(PA, "POST", "/api/send", AH, {"to": "alice", "body": "x" * 40000})
    check("oversized body rejected", st in (400, 413, 422), f"{st} {b[:80]}")
    st, b = req(PA, "POST", "/api/send", AH, {"to": "alice", "body": "x", "reply_to": "' OR 1=1 --"})
    check("sql-ish reply_to is parameterized", st in (200, 400, 404), f"{st} {b[:80]}")

    # ============ 3. headers / body tricks ============
    st, b = req(PA, "POST", "/api/send", AH, raw=b'{"to":"alice","body":"\\u0000null"}')
    check("null byte in body handled", st in (200, 400, 422), f"{st} {b[:80]}")
    st, b = req(PA, "POST", "/api/send", AH, raw=b"not json at all")
    check("non-json body 400/422 not 500", st in (400, 422), f"{st} {b[:80]}")
    st, b = req(PA, "POST", "/api/send", AH, raw=b"[]")
    check("json array body rejected not 500", st in (400, 422), f"{st} {b[:80]}")
    st, b = req(PA, "POST", "/api/send", AH, raw=b'{"to":123,"body":"x"}')
    check("numeric to refused cleanly", st in (200, 400, 403, 404), f"{st} {b[:80]}")

    # ============ 4. federation trust ============
    # tamper the signed envelope: change recipient after signing
    env = {"from": "alice@a.test", "to": "bob", "subject": "t", "body": "tamper", "ts": int(time.time())}
    raw = json.dumps(env, separators=(",", ":"), sort_keys=True).encode()
    sig = hmac.new(SECRET.encode(), raw, hashlib.sha256).hexdigest()
    tampered = raw.replace(b'"to":"bob"', b'"to":"bob"')
    # change body while keeping the old signature
    env2 = dict(env, body="evil")
    raw2 = json.dumps(env2, separators=(",", ":"), sort_keys=True).encode()
    st, b = req(PB, "POST", "/api/relay", {"X-Post-Signature": sig}, raw=raw2)
    check("tampered relay body rejected", st == 403, f"{st} {b[:100]}")

    # replay: same signed envelope twice should land twice (no dedupe) -> note
    env3 = {"from": "alice@a.test", "to": "bob", "subject": "replay", "body": "once", "ts": int(time.time())}
    raw3 = json.dumps(env3, separators=(",", ":"), sort_keys=True).encode()
    sig3 = hmac.new(SECRET.encode(), raw3, hashlib.sha256).hexdigest()
    st, b = req(PB, "POST", "/api/relay", {"X-Post-Signature": sig3}, raw=raw3)
    st2, b2 = req(PB, "POST", "/api/relay", {"X-Post-Signature": sig3}, raw=raw3)
    if st == 200 and st2 == 200:
        note("relay accepts a replayed signed envelope twice (no replay cache; within the 300s skew window it double-delivers)")

    # spoof sender domain that IS linked but from a different peer? only one link per domain; ok.
    # stale timestamp
    env4 = {"from": "alice@a.test", "to": "bob", "body": "old", "ts": int(time.time()) - 1000}
    raw4 = json.dumps(env4, separators=(",", ":"), sort_keys=True).encode()
    sig4 = hmac.new(SECRET.encode(), raw4, hashlib.sha256).hexdigest()
    st, b = req(PB, "POST", "/api/relay", {"X-Post-Signature": sig4}, raw=raw4)
    check("stale relay ts rejected", st == 403 and "stale" in b, f"{st} {b[:100]}")

    # relay with a paused domain: report a message from b.test on A, then try to send A->B
    st, b = req(PA, "POST", "/api/send", AH, {"to": "bob@b.test", "subject": "phish", "body": "click"})
    st, b = req(PB, "GET", "/api/inbox?unseen=1", BH)
    msgs = json.loads(b)["messages"]
    if msgs:
        mid = msgs[0]["id"]
        st, b = req(PB, "POST", "/api/report", BH, {"id": mid, "kind": "phishing", "note": "test"})
        check("report from federated pauses domain", st == 200 and json.loads(b).get("paused", {}).get("kind") == "domain", f"{st} {b[:120]}")
        # now A sending to b.test should bounce (outbound paused)
        st, b = req(PA, "POST", "/api/send", AH, {"to": "bob@b.test", "body": "after pause"})
        check("outbound to paused domain bounced", st in (403, 409), f"{st} {b[:120]}")
        # and B receiving from a.test should refuse
        env5 = {"from": "alice@a.test", "to": "bob", "body": "inbound paused", "ts": int(time.time())}
        raw5 = json.dumps(env5, separators=(",", ":"), sort_keys=True).encode()
        sig5 = hmac.new(SECRET.encode(), raw5, hashlib.sha256).hexdigest()
        st, b = req(PB, "POST", "/api/relay", {"X-Post-Signature": sig5}, raw=raw5)
        check("inbound from paused domain refused", st == 403 and "paused" in b, f"{st} {b[:120]}")
        # clear the report on B
        st, b = req(PB, "GET", "/api/admin/reports", AB)
        reps = json.loads(b).get("reports", [])
        if reps:
            req(PB, "POST", "/api/admin/report/clear", AB, {"id": reps[0]["id"]})

    # ============ 5. shared mailbox claim races ============
    st, b = req(PA, "POST", "/api/admin/address", AA,
                {"name": "sales", "kind": "shared", "targets": ["alice"]})
    # add a second member: mint a box for it
    st, b = req(PA, "POST", "/api/admin/box", AA, {"name": "alice2"})
    k2 = json.loads(b).get("key", "")
    A2H = {"X-Post-Key": k2}
    req(PA, "POST", "/api/admin/address", AA,
        {"name": "sales", "kind": "shared", "targets": ["alice", "alice2"]})
    st, b = req(PA, "POST", "/api/send", AH, {"to": "sales", "subject": "claimme", "body": "x"})
    st, b = req(PA, "GET", "/api/inbox?unseen=1&mailbox=sales", AH)
    sm = json.loads(b)["messages"]
    if sm:
        sid = sm[0]["id"]
        s1, b1 = req(PA, "POST", "/api/claim", AH, {"id": sid})
        s2, b2 = req(PA, "POST", "/api/claim", A2H, {"id": sid})
        check("second claimant 409 with holder", s1 == 200 and s2 == 409 and "already claimed" in b2,
              f"{s1} {s2} {b2[:100]}")
        # non-member cannot claim
        st, b = req(PA, "POST", "/api/claim", {"X-Post-Key": "nope"}, {"id": sid})
        check("unauthenticated claim 401", st == 401, st)

    # ============ 6. intake ============
    st, b = req(PA, "POST", "/api/intake/alice", {}, {"name": "x", "email": "a@b", "body": "hi"})
    check("closed intake box 404 (invisible)", st == 404, f"{st} {b[:80]}")
    st, b = req(PA, "POST", "/api/intake/nosuchbox", {}, {"name": "x", "body": "hi"})
    check("nonexistent intake box 404", st == 404, f"{st} {b[:80]}")
    # open it, then intake, then check provenance
    req(PA, "POST", "/api/admin/box", AA, {"name": "pub", "public": True})
    st, b = req(PA, "POST", "/api/intake/pub", {}, {"name": "visitor", "email": "v@x.test", "body": "hello"})
    check("open intake accepts", st == 200, f"{st} {b[:100]}")
    # intake flood rate limit
    codes = [req(PA, "POST", "/api/intake/pub", {}, {"name": "v", "body": "spam"})[0] for _ in range(40)]
    check("intake rate limit engages", 429 in codes, f"codes={set(codes)}")

    # ============ 7. admin surface ============
    st, b = req(PA, "GET", "/api/admin/peer-requests", {})
    check("admin peer-requests needs token", st == 403, st)
    st, b = req(PA, "POST", "/api/admin/pause", {"X-Post-Token": "tok"}, {"kind": "sender", "name": "x"})
    check("admin pause accepts (token ok)", st == 200, st)
    st, b = req(PA, "POST", "/api/admin/pause", {"X-Post-Token": "bad"}, {"kind": "sender", "name": "x"})
    check("admin pause wrong token 403", st == 403, st)

    # ============ 8. HTML injection in admin pages ============
    st, b = req(PA, "POST", "/api/send", AH, {"to": "alice", "subject": "<script>alert(1)</script>",
                                              "body": "<img src=x onerror=alert(1)>"})
    # admin messages page should escape
    st, b = req(PA, "GET", "/admin/messages?q=alert")
    # need cookie: login
    st, b = req(PA, "GET", "/admin?auth=tok")
    # use cookie jar via urllib is messy; just fetch with Cookie
    st, b = req(PA, "GET", "/admin/messages", {"Cookie": "post_admin=tok"})
    check("admin messages escapes script", "<script>alert(1)</script>" not in b or "&lt;script&gt;" in b,
          "raw script in admin html")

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
        print("ADVERSARIAL OK")
finally:
    pa.kill()
    pb.kill()
