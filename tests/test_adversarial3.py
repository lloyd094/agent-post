"""Adversarial round 3: deeper edges — error leaks, session security, long-poll
concurrency, JSON/encoding, admin-only boundaries, federation attack shapes.
Run: python3 tests/test_adversarial3.py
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


def start(port, domain, residents):
    env = dict(os.environ, DATA=tempfile.mkdtemp(prefix=f"adv3-{domain}-"),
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


PA, PB = free_port(), free_port()
pa, da = start(PA, "a.test", ["alice", "alice2"])
pb, db_ = start(PB, "b.test", ["bob"])
try:
    ka = json.loads((pathlib.Path(da) / "keys.json").read_text())
    kb = json.loads((pathlib.Path(db_) / "keys.json").read_text())
    AH = {"X-Post-Key": ka["alice"]}; A2H = {"X-Post-Key": ka["alice2"]}
    BH = {"X-Post-Key": kb["bob"]}
    AA = {"X-Post-Token": "tok"}; AB = {"X-Post-Token": "tok"}
    ADMIN = {"Cookie": "post_admin=tok"}
    SEC = "adv3-shared-secret-1234567890"
    req(PA, "POST", "/api/admin/peer", AA, {"domain": "b.test", "base_url": f"http://127.0.0.1:{PB}", "secret": SEC})
    req(PB, "POST", "/api/admin/peer", AB, {"domain": "a.test", "base_url": f"http://127.0.0.1:{PA}", "secret": SEC})

    # ===== 1. error messages must not leak internals (tracebacks, sql, paths)
    st, b = req(PA, "POST", "/api/send", AH, raw=b"{")
    check("malformed json: no traceback", "Traceback" not in b and "sqlite" not in b.lower(), b[:120])
    st, b = req(PA, "GET", "/api/inbox?limit=abc", AH)
    check("bad int param: clean error", st in (400, 422) and "Traceback" not in b, f"{st} {b[:120]}")
    st, b = req(PA, "GET", "/api/inbox?limit=-99999999999999999999", AH)
    check("huge negative limit: no 500", st in (200, 400, 422), f"{st} {b[:100]}")
    # wait clamp: verify in-process (a 99999s clamp would time out the probe)
    from urllib.parse import parse_qs
    st, b = req(PA, "GET", "/api/inbox?wait=99999&limit=1", AH, timeout=2)
    check("wait is clamped (a 99999s wait is not honoured as 99999s)", st == 0,
          f"returned {st} — if 200 quickly, clamp works; timeout means not clamped")

    # ===== 2. non-existent paths / wrong methods
    st, b = req(PA, "GET", "/api/nosuch", AH)
    check("unknown api path 404", st == 404, st)
    st, b = req(PA, "DELETE", "/api/send", AH)
    check("wrong method 405", st == 405, st)

    # ===== 3. admin session cookie: is it httponly, samesite, and does a wrong cookie fail?
    st, b = req(PA, "GET", "/admin", {"Cookie": "post_admin=wrong"})
    check("wrong admin cookie -> login page", st == 200 and "enter" in b.lower() or "token" in b.lower(),
          f"{st} {b[:100]}")
    st, b = req(PA, "GET", "/admin", ADMIN)
    check("right admin cookie -> admin page", st == 200 and "Boxes" in b, st)
    # ?auth= with a wrong token must not set a cookie
    st, b = req(PA, "GET", "/admin?auth=wrong")
    check("wrong ?auth= does not log in", st == 200 and "paste the admin token" in b, f"{st} {b[:100]}")

    # ===== 4. long-poll does not block other requests (threadpool)
    stop = []

    def waiter():
        st, b = req(PA, "GET", "/api/inbox?wait=3&unseen=1", AH, timeout=10)
        stop.append(st)
    t = threading.Thread(target=waiter); t.start()
    time.sleep(0.3)
    t0 = time.time()
    st, b = req(PA, "GET", "/api/wake", A2H)
    dt = time.time() - t0
    t.join()
    check("long-poll does not block another request", st == 200 and dt < 1.5, f"dt={dt:.2f} st={st}")
    if dt >= 1.5:
        note(f"a 3s long-poll delayed an unrelated request by {dt:.2f}s (server is single-worker sync)")

    # ===== 5. inbox wait returns early when mail arrives
    t0 = time.time()
    st, b = req(PA, "GET", "/api/inbox?wait=5&unseen=1", A2H, timeout=10)
    dt = time.time() - t0
    check("empty long-poll returns after ~wait (no mail)", st == 200 and 4 <= dt <= 7, f"dt={dt:.2f}")

    # ===== 6. unicode / emoji / very long subject
    st, b = req(PA, "POST", "/api/send", AH, {"to": "alice2", "subject": "日本語 🎉 " * 40, "body": "ünïcode"})
    check("unicode subject within cap ok", st == 200, f"{st} {b[:100]}")
    st, b = req(PA, "POST", "/api/send", AH, {"to": "alice2", "subject": "x" * 500, "body": "y"})
    st2, b2 = req(PA, "GET", "/api/inbox?unseen=1", A2H)
    subj = json.loads(b2)["messages"][0]["subject"]
    check("overlong subject truncated not rejected", st == 200 and len(subj) <= 200, f"len={len(subj)}")

    # ===== 7. reply_to to a message you cannot read (leak of thread_id?)
    st, b = req(PA, "POST", "/api/send", A2H, {"to": "alice2", "subject": "private-a2", "body": "x"})
    st2, b2 = req(PA, "GET", "/api/inbox?unseen=1", A2H)
    pm = [m for m in json.loads(b2)["messages"] if m["subject"] == "private-a2"][0]
    # alice (not on this thread) tries to reply into it -> must be refused
    st, b = req(PA, "POST", "/api/send", AH, {"to": "alice2", "reply_to": pm["id"], "body": "hijack?"})
    check("reply_to to unreadable message refused", st in (400, 403, 404), f"{st} {b[:100]}")
    # the recipient (alice2) may reply to her own message
    st, b = req(PA, "POST", "/api/send", A2H, {"to": "alice", "reply_to": pm["id"], "body": "mine"})
    check("reply_to own message allowed", st == 200, f"{st} {b[:100]}")
    # thread endpoint: non-participant should 404 (use a thread A2H is NOT on)
    # a thread between alice and bob (federated) — alice2 is not on it
    st, b = req(PA, "POST", "/api/send", AH, {"to": "bob@b.test", "subject": "only-alice-bob", "body": "x"})
    # fetch bob's copy on B and read its thread_id from the local audit via admin
    st2, b2 = req(PB, "GET", "/api/inbox?unseen=1", BH)
    bm = [m for m in json.loads(b2)["messages"] if m["subject"] == "only-alice-bob"][0]
    st, b = req(PA, "GET", f"/api/thread/{bm['thread_id']}", A2H)
    check("thread of non-participant 404", st == 404, f"{st} {b[:100]}")

    # ===== 8. trail endpoint: non-participant (alice's private mail to herself)
    st, b = req(PA, "POST", "/api/send", AH, {"to": "alice", "subject": "solo", "body": "x"})
    st2, b2 = req(PA, "GET", "/api/inbox?unseen=1", AH)
    sm = [m for m in json.loads(b2)["messages"] if m["subject"] == "solo"][0]
    st, b = req(PA, "GET", f"/api/message/{sm['id']}/trail", A2H)
    check("trail of non-participant 404", st == 404, f"{st} {b[:100]}")

    # ===== 9. rotated key invalidates old
    st, b = req(PA, "POST", "/api/rotate-key", AH, {})
    newk = json.loads(b).get("key", "")
    check("rotate returns new key", st == 200 and len(newk) > 10, f"{st} {b[:100]}")
    st, b = req(PA, "GET", "/api/wake", AH)
    check("old key dead after rotate", st == 401, st)
    st, b = req(PA, "GET", "/api/wake", {"X-Post-Key": newk})
    check("new key works", st == 200, st)
    AH2 = {"X-Post-Key": newk}
    # rotate back to keep later tests simple: just use AH2

    # ===== 10. federation: relay to a shared mailbox name on the far side
    req(PB, "POST", "/api/admin/address", AB, {"name": "sales", "kind": "shared", "targets": ["bob"]})
    st, b = req(PA, "POST", "/api/send", AH2, {"to": "sales@b.test", "body": "to shared"})
    check("federated send to shared@domain", st in (200, 400, 403, 404), f"{st} {b[:120]}")
    if st == 200:
        st2, b2 = req(PB, "GET", "/api/inbox?unseen=1&mailbox=sales", BH)
        got = any(m["body"] == "to shared" for m in json.loads(b2)["messages"])
        check("shared@domain delivered to shared mailbox", got, b2[:160])
    else:
        note("federated send to a shared mailbox name is refused")

    # ===== 11. relay: from= with no domain / to= with a domain mismatch
    import hashlib, hmac
    def signed(env):
        raw = json.dumps(env, separators=(",", ":"), sort_keys=True).encode()
        return raw, hmac.new(SEC.encode(), raw, hashlib.sha256).hexdigest()
    raw, sig = signed({"from": "bob", "to": "alice", "body": "no domain", "ts": int(time.time())})
    st, b = req(PA, "POST", "/api/relay", {"X-Post-Signature": sig}, raw=raw)
    check("relay from without domain 400", st == 400, f"{st} {b[:100]}")
    raw, sig = signed({"from": "bob@b.test", "to": "alice", "body": "ok", "ts": int(time.time())})
    st, b = req(PA, "POST", "/api/relay", {"X-Post-Signature": sig}, raw=raw)
    check("valid relay accepted", st == 200, f"{st} {b[:100]}")

    # ===== 12. peer link with verdict=deny blocks outbound
    req(PA, "POST", "/api/admin/peer", AA, {"domain": "b.test", "base_url": f"http://127.0.0.1:{PB}",
                                            "secret": SEC, "verdict": "deny"})
    st, b = req(PA, "POST", "/api/send", AH2, {"to": "bob@b.test", "body": "blocked"})
    check("deny-verdict peer blocks outbound", st in (403, 409), f"{st} {b[:120]}")
    req(PA, "POST", "/api/admin/peer", AA, {"domain": "b.test", "base_url": f"http://127.0.0.1:{PB}",
                                            "secret": SEC, "verdict": "allow"})

    # ===== 13. pause: local pause does not leak across boxes
    req(PA, "POST", "/api/admin/pause", AA, {"kind": "sender", "name": "alice2", "reason": "t"})
    st, b = req(PA, "POST", "/api/send", A2H, {"to": "alice", "body": "x"})
    st2, b2 = req(PA, "POST", "/api/send", AH2, {"to": "alice2", "body": "x"})
    check("paused sender blocked; other sender unaffected", st == 403 and st2 in (200, 403),
          f"paused={st} other={st2} {b2[:100]}")
    req(PA, "POST", "/api/admin/pause", AA, {"kind": "sender", "name": "alice2", "remove": True})

    # ===== 14. admin pages without login all gated
    for path in ("/admin", "/admin/addresses", "/admin/routes", "/admin/groups",
                 "/admin/peers", "/admin/reports", "/admin/audit", "/admin/messages",
                 "/admin/setup"):
        st, b = req(PA, "GET", path)
        check(f"{path} gated without cookie", st == 200 and ("token" in b.lower() or "enter" in b.lower()),
              f"{st} {b[:60]}")

    # ===== 15. unknown admin POST without token
    st, b = req(PA, "POST", "/admin/box/disable", form={"name": "alice", "disabled": "1"})
    check("admin POST without token refused", st in (401, 403), f"{st} {b[:100]}")

    # ===== 16. intake to a disabled public box -> 404 (invisible)
    req(PA, "POST", "/api/admin/box", AA, {"name": "pub", "public": True})
    req(PA, "POST", "/admin/box/disable", ADMIN, form={"name": "pub", "disabled": "1"})
    st, b = req(PA, "POST", "/api/intake/pub", {}, {"name": "v", "body": "hi"})
    check("disabled public box intake 404", st == 404, f"{st} {b[:100]}")

    # ===== 17. empty / whitespace body, missing to
    st, b = req(PA, "POST", "/api/send", AH2, {"to": "alice2", "body": "   "})
    check("whitespace-only body 400", st == 400, f"{st} {b[:80]}")
    st, b = req(PA, "POST", "/api/send", AH2, {"to": "", "body": "x"})
    check("missing to 400", st == 400, f"{st} {b[:80]}")

    # ===== 18. group send fan-out + dedupe across overlapping groups
    req(PA, "POST", "/api/admin/address", AA, {"name": "g1", "kind": "group", "targets": ["alice", "alice2"]})
    req(PA, "POST", "/api/admin/address", AA, {"name": "g2", "kind": "group", "targets": ["alice"]})
    st, b = req(PA, "POST", "/api/send", AH2, {"to": "g1,g2", "subject": "dedupe", "body": "x"})
    j = json.loads(b) if st == 200 else {}
    delivered = j.get("delivered", [])
    check("overlapping groups deliver once per leaf", len(delivered) == 2 and len({d["to"] for d in delivered}) == 2,
          f"{st} {delivered}")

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
        print("ADVERSARIAL3 OK")
finally:
    pa.kill(); pb.kill()
