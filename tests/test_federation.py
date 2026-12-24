"""Federation test: two posts on two ports, linked by a shared secret.

post A = a.test (box: alice), post B = b.test (box: bob). Both are separate
sqlite DBs in separate temp dirs, served by real uvicorn servers.

Covers: whitelist-only outbound, signed relay inbound, bad signature rejected,
unlinked domain bounced, inbound @peer: deny rule, and that a relayed message
lands in the recipient's inbox with the right sender address.
"""
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

APP = pathlib.Path(__file__).resolve().parent.parent / "app"
SECRET = "shared-secret-for-federation-test-1234"

failures = []


def check(name, cond, detail=""):
    if not cond:
        failures.append(f"{name}: {detail}")
    print(("PASS " if cond else "FAIL ") + name + (f" — {detail}" if detail and not cond else ""))


def start(port, domain, residents):
    """Boot a post in a subprocess with its own DATA + domain."""
    env = dict(os.environ, DATA=tempfile.mkdtemp(prefix=f"fed-{domain}-"),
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


def req(port, method, path, headers=None, body=None, raw=None, form=None):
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
        with urllib.request.urlopen(r, timeout=10) as resp:
            return resp.status, resp.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()


PA, PB = 0, 0  # picked free at runtime (fixed ports collide with stray local servers)


def free_port() -> int:
    import socket
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


PA, PB = free_port(), free_port()
pa, data_a = start(PA, "a.test", ["alice"])
pb, data_b = start(PB, "b.test", ["bob"])
try:
    keys_a = json.loads((pathlib.Path(data_a) / "keys.json").read_text())
    keys_b = json.loads((pathlib.Path(data_b) / "keys.json").read_text())
    AH = {"X-Post-Key": keys_a["alice"]}
    BH = {"X-Post-Key": keys_b["bob"]}
    ADMIN_A = {"X-Post-Token": "tok"}
    ADMIN_B = {"X-Post-Token": "tok"}

    # --- no link: sending to the other domain bounces (whitelist-only)
    st, b = req(PA, "POST", "/api/send", AH, {"to": "bob@b.test", "body": "hi bob"})
    check("unlinked domain bounces 403", st == 403 and "no peer link" in b, f"{st} {b[:120]}")

    # --- link A -> B (outbound) and B -> A (inbound)
    st, b = req(PA, "POST", "/api/admin/peer", ADMIN_A,
                {"domain": "b.test", "base_url": f"http://127.0.0.1:{PB}", "secret": SECRET})
    check("link A->B", st == 200, f"{st} {b[:100]}")
    st, b = req(PB, "POST", "/api/admin/peer", ADMIN_B,
                {"domain": "a.test", "base_url": f"http://127.0.0.1:{PA}", "secret": SECRET})
    check("link B->A", st == 200, f"{st} {b[:100]}")

    # --- send across the link
    st, b = req(PA, "POST", "/api/send", AH, {"to": "bob@b.test", "subject": "hello", "body": "hi bob"})
    check("relayed send ok", st == 200 and json.loads(b)["delivered"][0].get("relayed"), f"{st} {b[:160]}")

    # --- it landed in bob's inbox with the federated sender address
    st, b = req(PB, "GET", "/api/inbox?unseen=1", BH)
    j = json.loads(b)
    check("bob got the relayed mail", j["count"] == 1 and j["messages"][0]["body"] == "hi bob"
          and j["messages"][0]["sender"] == "alice@a.test", f"{st} {b[:200]}")

    # --- reply crosses back
    mid = j["messages"][0]["id"]
    st, b = req(PB, "POST", "/api/send", BH,
                {"to": "alice@a.test", "reply_to": mid, "body": "hi alice"})
    check("reply relayed back", st == 200, f"{st} {b[:160]}")
    st, b = req(PA, "GET", "/api/inbox?unseen=1", AH)
    j = json.loads(b)
    check("alice got the reply", j["count"] == 1 and j["messages"][0]["sender"] == "bob@b.test", b[:200])

    # --- bad signature on the relay endpoint is rejected
    raw = json.dumps({"from": "bob@b.test", "to": "alice", "body": "forged"}).encode()
    st, b = req(PA, "POST", "/api/relay", {"X-Post-Signature": "0" * 64}, raw=raw)
    check("bad signature 403", st == 403 and "bad signature" in b, f"{st} {b[:120]}")
    st, b = req(PA, "POST", "/api/relay", {}, raw=raw)
    check("missing signature 403", st == 403, f"{st} {b[:120]}")

    # --- unlinked domain hitting /api/relay is refused even with a signature
    raw2 = json.dumps({"from": "eve@evil.test", "to": "alice", "body": "hi"}).encode()
    import hmac as _hmac, hashlib as _hashlib
    sig = _hmac.new(SECRET.encode(), raw2, _hashlib.sha256).hexdigest()
    st, b = req(PA, "POST", "/api/relay", {"X-Post-Signature": sig}, raw=raw2)
    check("unlinked sender domain 403", st == 403 and "no peer link" in b, f"{st} {b[:120]}")

    # --- inbound allowlist: a receive rule @peer:a.test deny blocks alice's mail
    st, b = req(PB, "POST", "/api/admin/rule", ADMIN_B,
                {"owner": "bob", "direction": "receive", "peer": "@peer:a.test",
                 "verdict": "deny", "reason": "no a.test"})
    check("peer deny rule set", st == 200, f"{st} {b[:100]}")
    st, b = req(PA, "POST", "/api/send", AH, {"to": "bob@b.test", "body": "blocked"})
    check("inbound deny blocks the relay", st == 403 and "blocks mail from @peer:a.test" in b, f"{st} {b[:160]}")

    # --- removing the link closes the path again
    st, b = req(PA, "POST", "/api/admin/peer", ADMIN_A, {"domain": "b.test", "verdict": "remove"})
    check("peer removed", st == 200, f"{st} {b[:100]}")
    st, b = req(PA, "POST", "/api/send", AH, {"to": "bob@b.test", "body": "after remove"})
    check("removed link bounces", st == 403 and "no peer link" in b, f"{st} {b[:120]}")

    # --- federation request flow: B asks A (request filed at A), A approves
    # clear B's side of the earlier link so the request isn't "already-linked"
    req(PB, "POST", "/api/admin/peer", ADMIN_B, {"domain": "a.test", "verdict": "remove"})
    st, b = req(PA, "POST", "/api/peer/request", None,
                {"domain": "b.test", "base_url": f"http://127.0.0.1:{PB}",
                 "contact": "admin@b.test", "note": "let us talk"})
    check("request filed", st == 200 and json.loads(b)["status"] == "pending", f"{st} {b[:120]}")
    rid = json.loads(b)["id"]
    st, b = req(PA, "GET", "/api/admin/peer-requests", ADMIN_A)
    check("admin sees pending request", st == 200 and any(r["id"] == rid for r in json.loads(b)["requests"]),
          f"{st} {b[:200]}")
    # approving creates the link on A and notifies B's /api/peer/accept
    st, b = req(PA, "POST", "/api/admin/peer/decide", ADMIN_A,
                {"id": rid, "verdict": "approve"})
    j = json.loads(b)
    check("approve links and notifies", st == 200 and j["status"] == "approved"
          and j["notified"] is True, f"{st} {b[:200]}")
    # B now has a link back to A (created by /api/peer/accept)
    st, b = req(PB, "GET", "/api/admin/peer-requests", ADMIN_B)
    check("B has accepted link recorded", st == 200, f"{st} {b[:120]}")
    # mail now flows both ways without manual secret exchange
    st, b = req(PB, "POST", "/api/send", BH, {"to": "alice@a.test", "body": "via request"})
    check("mail flows after approved request", st == 200, f"{st} {b[:160]}")
    # re-deciding an approved request is refused
    st, b = req(PA, "POST", "/api/admin/peer/decide", ADMIN_A, {"id": rid, "verdict": "approve"})
    check("re-decide 409", st == 409, f"{st} {b[:120]}")
    # deny path
    st, b = req(PA, "POST", "/api/peer/request", None,
                {"domain": "evil.test", "base_url": "http://127.0.0.1:9"})
    rid2 = json.loads(b)["id"]
    st, b = req(PA, "POST", "/api/admin/peer/decide", ADMIN_A, {"id": rid2, "verdict": "deny"})
    check("deny works", st == 200 and json.loads(b)["status"] == "denied", f"{st} {b[:120]}")
    # request endpoint is rate-limited and validates input
    st, b = req(PA, "POST", "/api/peer/request", {"domain": "nodot", "base_url": "http://x"})
    check("bad domain 400", st == 400, f"{st} {b[:100]}")

    # --- admin UI form: B asks A via /admin/peer/request (no curl needed)
    # (A already approved B earlier; remove that link on A so the form files fresh)
    req(PA, "POST", "/api/admin/peer", ADMIN_A, {"domain": "b.test", "verdict": "remove"})
    COOKIE_B = {"Cookie": "post_admin=tok"}
    COOKIE_A = {"Cookie": "post_admin=tok"}
    st, b = req(PB, "POST", "/admin/peer/request", COOKIE_B, form={
        "domain": "a.test", "base_url": f"http://127.0.0.1:{PA}",
        "contact": "admin@b.test", "note": "from the form"})
    check("form files request at peer", st in (200, 303), f"{st} {b[:120]}")
    st, b = req(PA, "GET", "/api/admin/peer-requests", ADMIN_A)
    pend = [r for r in json.loads(b)["requests"] if r["domain"] == "b.test"]
    check("form request appears on A", st == 200 and bool(pend), f"{st} {b[:200]}")
    # Peers page shows the pending request with approve/deny buttons
    st, b = req(PA, "GET", "/admin/peers", COOKIE_A)
    check("peers page lists request", st == 200 and "Federation requests" in b
          and "approve" in b, f"{st} {b[:200]}")
    # approving via the admin form links both sides
    st, b = req(PA, "POST", "/admin/peer/decide", COOKIE_A,
                form={"id": str(pend[0]["id"]), "verdict": "approve"})
    check("form approve ok", st in (200, 303), f"{st} {b[:120]}")
    # clear the earlier @peer:a.test deny rule so bob accepts alice again
    req(PB, "POST", "/api/admin/rule", ADMIN_B,
        {"owner": "bob", "direction": "receive", "peer": "@peer:a.test", "verdict": "allow"})
    st, b = req(PA, "POST", "/api/send", AH, {"to": "bob@b.test", "body": "after form approve"})
    check("mail flows after form approve", st == 200, f"{st} {b[:160]}")

    # --- replay window: a stale signed envelope is refused
    import hashlib as _h, hmac as _hm, sqlite3 as _sq0
    con = _sq0.connect(pathlib.Path(data_b) / "post.db")
    con.row_factory = _sq0.Row
    b_secret = con.execute("SELECT secret FROM peers WHERE domain='a.test'").fetchone()["secret"]
    con.close()
    stale = json.dumps({"from": "alice@a.test", "to": "bob", "body": "old",
                        "ts": int(time.time()) - 3600}, sort_keys=True).encode()
    sig = _hm.new(b_secret.encode(), stale, _h.sha256).hexdigest()
    st, b = req(PB, "POST", "/api/relay", {"X-Post-Signature": sig}, raw=stale)
    check("stale relay envelope refused", st == 403 and "stale" in b, f"{st} {b[:120]}")

    # --- replay: the same signed envelope accepted once, then 409
    fresh = json.dumps({"from": "alice@a.test", "to": "bob", "body": "once",
                        "ts": int(time.time())}, sort_keys=True).encode()
    sigf = _hm.new(b_secret.encode(), fresh, _h.sha256).hexdigest()
    st, b = req(PB, "POST", "/api/relay", {"X-Post-Signature": sigf}, raw=fresh)
    st2, b2 = req(PB, "POST", "/api/relay", {"X-Post-Signature": sigf}, raw=fresh)
    check("replayed relay envelope refused 409", st == 200 and st2 == 409, f"{st} {st2} {b2[:120]}")

    # --- report a federated message -> the whole sending domain is paused
    st, b = req(PB, "GET", "/api/inbox?unseen=1", BH)
    msgs = json.loads(b)["messages"]
    fed_mid = next(m["id"] for m in msgs if m["sender"] == "alice@a.test")
    st, b = req(PB, "POST", "/api/report", BH,
                {"id": fed_mid, "kind": "phishing", "note": "fake invoice"})
    check("federated report pauses the domain", st == 200
          and json.loads(b)["paused"] == {"kind": "domain", "name": "a.test"}, f"{st} {b[:160]}")
    # inbound from the paused domain is refused
    st, b = req(PA, "POST", "/api/send", AH, {"to": "bob@b.test", "body": "blocked now"})
    check("paused domain refuses outbound", st == 403 and "paused" in b, f"{st} {b[:160]}")
    # the domain is paused both ways: B cannot send to it either
    st, b = req(PB, "POST", "/api/send", BH, {"to": "alice@a.test", "body": "reply blocked"})
    check("paused domain refuses reply", st == 403 and "paused" in b, f"{st} {b[:160]}")
    # admin clears the report -> the domain works again
    st, b = req(PB, "GET", "/api/admin/peer-requests", ADMIN_B)
    st, b = req(PB, "POST", "/api/report", BH, {"id": fed_mid})  # idempotent second report
    check("second report still ok", st == 200, f"{st} {b[:120]}")
    # clear via the admin page handler (form post with cookie)
    import sqlite3 as _sq
    con = _sq.connect(pathlib.Path(data_b) / "post.db")
    con.row_factory = _sq.Row
    rid = con.execute("SELECT id FROM reports WHERE msg_id=? ORDER BY id DESC",
                      (fed_mid,)).fetchone()["id"]
    con.close()
    st, b = req(PB, "POST", "/admin/report/clear", {"Cookie": "post_admin=tok"},
                form={"id": str(rid)})
    check("clear domain report 303", st in (200, 303), f"{st} {b[:120]}")
    st, b = req(PA, "POST", "/api/send", AH, {"to": "bob@b.test", "body": "after clear"})
    check("mail flows after domain clear", st == 200, f"{st} {b[:160]}")
finally:
    pa.kill()
    pb.kill()

print("----")
if failures:
    print(f"{len(failures)} FAILED")
    raise SystemExit(1)
print("FEDERATION OK")
