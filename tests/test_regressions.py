"""Regression checks for the bugs found by probing the live post (2026-12-23).

Each check failed against the pre-fix code:
  - non-object JSON body -> 500 (send/ack/admin)
  - rule re-set was a no-op (duplicate rows, oldest won)
  - inbox limit=-1 returned everything; unseen was truthy not 0/1
  - /admin/rule/clear with a non-int id -> 500
  - rules accepted for unknown boxes/groups
  - group-add silently no-op'd for an unknown group

Run: python3 tests/test_regressions.py
"""
import json
import os
import pathlib
import sys
import tempfile

TMP = tempfile.mkdtemp(prefix="post-regress-")
os.environ["DATA"] = TMP
os.environ["POST_TOKEN"] = "test-admin-token"
os.environ["RESIDENTS"] = "atlas,rook,bishop"
os.environ["POST_MODE"] = "allow"

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent / "app"))

from starlette.testclient import TestClient  # noqa: E402
import post_app  # noqa: E402

failures = []


def check(name, cond, detail=""):
    if not cond:
        failures.append(f"{name}: {detail}")
    print(("PASS " if cond else "FAIL ") + name + (f" — {detail}" if detail and not cond else ""))


with TestClient(post_app._app) as c:
    KEYS = json.loads((pathlib.Path(TMP) / "keys.json").read_text())
    A, R = KEYS["atlas"], KEYS["rook"]
    AH, RH = {"X-Post-Key": A}, {"X-Post-Key": R}
    ADH = {"X-Post-Token": "test-admin-token"}
    c.cookies.set(post_app.POST_COOKIE, "test-admin-token")

    # --- non-object JSON never 500s
    for raw in (b"[1,2]", b'"hi"', b"null", b"5"):
        r = c.post("/api/send", headers={**AH, "Content-Type": "application/json"}, content=raw)
        check(f"send non-object {raw!r} -> 400", r.status_code == 400, f"{r.status_code} {r.text[:80]}")
    r = c.post("/api/ack", headers={**AH, "Content-Type": "application/json"}, content=b"[1]")
    check("ack non-object -> 400", r.status_code == 400, r.text[:80])
    r = c.post("/api/admin/box", headers={**ADH, "Content-Type": "application/json"}, content=b"[1]")
    check("admin box non-object -> 400", r.status_code == 400, r.text[:80])
    r = c.post("/api/admin/rule", headers={**ADH, "Content-Type": "application/json"}, content=b'"x"')
    check("admin rule non-object -> 400", r.status_code == 400, r.text[:80])

    # --- rule re-set flips the verdict (was: duplicate rows, oldest won)
    r = c.post("/api/admin/rule", headers=ADH, json={
        "owner": "atlas", "direction": "send", "peer": "rook", "verdict": "deny", "reason": "no"})
    check("set deny rule", r.status_code == 200, r.text)
    r = c.post("/api/send", headers=AH, json={"to": "rook", "body": "x"})
    check("deny blocks", r.status_code == 403, r.text)
    r = c.post("/api/admin/rule", headers=ADH, json={
        "owner": "atlas", "direction": "send", "peer": "rook", "verdict": "allow", "reason": "ok"})
    check("re-set to allow", r.status_code == 200, r.text)
    r = c.post("/api/send", headers=AH, json={"to": "rook", "body": "x"})
    check("re-set allow now delivers (was 403 before fix)", r.status_code == 200, r.text)
    con = post_app.db()
    n = con.execute("SELECT COUNT(*) c FROM routes WHERE owner='atlas' AND direction='send' "
                    "AND peer='rook'").fetchone()["c"]
    con.close()
    check("one row per (owner,dir,peer) after re-set", n == 1, f"rows={n}")

    # --- inbox param clamping
    c.post("/api/send", headers=AH, json={"to": "atlas", "body": "one"})
    c.post("/api/send", headers=AH, json={"to": "atlas", "body": "two"})
    j = c.get("/api/inbox?unseen=1&limit=-1", headers=AH).json()
    check("limit=-1 clamps to 1 row", j["count"] == 1, f"count={j['count']}")
    j = c.get("/api/inbox?unseen=2", headers=AH).json()
    check("unseen=2 treated as unseen-only", all(m["acked_at"] is None for m in j["messages"]))

    # --- ack ids type check
    r = c.post("/api/ack", headers=AH, json={"ids": "abc"})
    check("ack ids non-list -> 400", r.status_code == 400, r.text[:80])
    r = c.post("/api/ack", headers=AH, json={"all": "yes"})
    check("ack all='yes' does not ack everything", r.json().get("acked", 0) == 0, r.text[:80])

    # --- admin rule clear bad id
    r = c.post("/admin/rule/clear", data={"id": "notanint"})
    check("rule clear bad id -> 400", r.status_code == 400, r.text[:80])

    # --- rule validation: unknown boxes / groups rejected
    r = c.post("/api/admin/rule", headers=ADH, json={
        "owner": "ghost", "direction": "send", "peer": "rook", "verdict": "deny"})
    check("rule unknown owner -> 400", r.status_code == 400, r.text[:80])
    r = c.post("/api/admin/rule", headers=ADH, json={
        "owner": "atlas", "direction": "send", "peer": "ghost", "verdict": "deny"})
    check("rule unknown peer -> 400", r.status_code == 400, r.text[:80])
    r = c.post("/api/admin/rule", headers=ADH, json={
        "owner": "atlas", "direction": "send", "peer": "@nope", "verdict": "deny"})
    check("rule unknown group -> 400", r.status_code == 400, r.text[:80])

    # --- group add to unknown group -> 404 (was silent 303)
    r = c.post("/admin/group/add", data={"grp": "nosuch", "name": "rook"})
    check("group add unknown group -> 404", r.status_code == 404, r.status_code)


# ---- internal extras: sent / thread / key rotation
with TestClient(post_app._app) as c:
    KEYS = json.loads((pathlib.Path(TMP) / "keys.json").read_text())
    A, R, B = KEYS["atlas"], KEYS["rook"], KEYS["bishop"]
    AH, RH, BH = {"X-Post-Key": A}, {"X-Post-Key": R}, {"X-Post-Key": B}

    r = c.post("/api/send", headers=AH, json={"to": "rook", "subject": "s1", "body": "hi rook"})
    mid = r.json()["delivered"][0]["id"]
    r = c.post("/api/send", headers=RH, json={"to": "atlas", "reply_to": mid, "body": "re: hi"})
    reply_id = r.json()["delivered"][0]["id"]

    # sent: only your own outbox
    j = c.get("/api/sent", headers=AH).json()
    mine = [m for m in j["messages"] if m["subject"] == "s1"]
    check("sent shows my mail", len(mine) == 1 and mine[0]["recipient"] == "rook", j)
    j = c.get("/api/sent", headers=RH).json()
    mine = [m for m in j["messages"] if m["reply_to"] == mid]
    check("sent for rook has the reply", len(mine) == 1, j)
    check("sent needs a key", c.get("/api/sent").status_code == 401)

    # thread: participant sees the whole conversation; non-participant 404
    con = post_app.db()
    tid = con.execute("SELECT thread_id FROM messages WHERE id=?", (reply_id,)).fetchone()["thread_id"]
    con.close()
    j = c.get(f"/api/thread/{tid}", headers=RH).json()
    check("thread: participant sees both", j["count"] == 2, j)
    check("thread: non-participant 404", c.get(f"/api/thread/{tid}", headers=BH).status_code == 404)
    check("thread: unknown id 404", c.get("/api/thread/deadbeef", headers=RH).status_code == 404)

    # rotate: new key works, old key dies
    r = c.post("/api/rotate-key", headers=AH)
    check("rotate returns a new key", r.status_code == 200 and r.json().get("key"), r.text[:100])
    newk = r.json()["key"]
    check("old key rejected after rotate", c.get("/api/inbox", headers=AH).status_code == 401)
    check("new key works", c.get("/api/inbox", headers={"X-Post-Key": newk}).status_code == 200)
    check("rotate needs a key", c.post("/api/rotate-key").status_code == 401)

# ---- public intake: unauthenticated mail to a box flagged public
with TestClient(post_app._app) as c:
    KEYS = json.loads((pathlib.Path(TMP) / "keys.json").read_text())
    A = KEYS["atlas"]
    AH = {"X-Post-Key": A}
    ADH = {"X-Post-Token": "test-admin-token"}
    c.cookies.set(post_app.POST_COOKIE, "test-admin-token")

    # a box that is NOT public refuses intake
    r = c.post("/api/intake/rook", json={"from": "visitor", "body": "hello"})
    check("intake on non-public box 403", r.status_code == 403, f"{r.status_code} {r.text[:80]}")
    # unknown box 404
    r = c.post("/api/intake/nosuch", json={"from": "v", "body": "hi"})
    check("intake unknown box 404", r.status_code == 404, f"{r.status_code}")
    # open intake on atlas via admin api
    mint = c.post("/api/admin/box", headers=ADH, json={"name": "contact", "host": "web", "public": True})
    check("mint public box", mint.status_code == 200 and mint.json().get("ok"), mint.text[:100])
    # anonymous mail lands in the box
    r = c.post("/api/intake/contact", json={"from": "visitor@example.com", "subject": "hi",
                                            "body": "I would like to talk"})
    check("intake accepted 200", r.status_code == 200, f"{r.status_code} {r.text[:100]}")
    inbox = c.get("/api/inbox?unseen=1", headers={"X-Post-Key": mint.json()["key"]}).json()
    check("public box got the mail", inbox["count"] == 1
          and inbox["messages"][0]["sender"] == "intake:visitor@example.com", inbox)
    # intake requires a body
    r = c.post("/api/intake/contact", json={"body": "  "})
    check("intake empty body 400", r.status_code == 400, r.status_code)
    # intake non-object json 400
    r = c.post("/api/intake/contact", content=b"[1]", headers={"Content-Type": "application/json"})
    check("intake non-object 400", r.status_code == 400, r.status_code)
    # close intake via admin form -> 403 again
    r = c.post("/admin/box/public", data={"name": "contact", "public": "0"})
    check("close intake 303", r.status_code in (200, 303), r.status_code)
    r = c.post("/api/intake/contact", json={"from": "v", "body": "hi"})
    check("intake closed 403", r.status_code == 403, r.status_code)
    # the audit log records the intake
    con = post_app.db()
    n = con.execute("SELECT COUNT(*) c FROM audit WHERE verdict='intake'").fetchone()["c"]
    con.close()
    check("intake audited", n == 1, n)

print("----")
if failures:
    print(f"{len(failures)} FAILED")
    raise SystemExit(1)
print("REGRESSIONS OK")
