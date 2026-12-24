"""Agent Post smoke: temp DATA + fleet of three, the whole surface.

Run: python3 tests/test_post.py   (seeds its own temp dir before import)
"""
import json
import os
import tempfile
import threading
import time

TMP = tempfile.mkdtemp(prefix="post-test-")
os.environ["DATA"] = TMP
os.environ["POST_TOKEN"] = "test-admin-token"
os.environ["RESIDENTS"] = "atlas,rook,bishop"
os.environ["POST_MODE"] = "allow"

import sys
import pathlib
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent / "app"))

from starlette.testclient import TestClient  # noqa: E402
import post_app  # noqa: E402

failures = []


def check(name: str, cond: bool, detail: str = ""):
    if not cond:
        failures.append(f"{name}: {detail}")
    print(("PASS " if cond else "FAIL ") + name + (f" — {detail}" if detail and not cond else ""))


with TestClient(post_app._app) as c:
    KEYS = json.loads((pathlib.Path(TMP) / "keys.json").read_text())
    assert set(KEYS) >= {"atlas", "rook", "bishop"}, KEYS
    A, R, B = KEYS["atlas"], KEYS["rook"], KEYS["bishop"]
    AH = {"X-Post-Key": A}
    RH = {"X-Post-Key": R}
    BH = {"X-Post-Key": B}
    ADH = {"X-Post-Token": "test-admin-token"}
    # --- health + auth boundary
    check("healthz", c.get("/healthz").json()["ok"] is True)
    r = c.post("/api/send", headers={"X-Post-Key": "nope"}, json={"to": "rook", "body": "x"})
    check("bad key 401", r.status_code == 401)
    r = c.post("/api/send", headers=AH, json={"to": "rook", "body": ""})
    check("empty body 400", r.status_code == 400)
    r = c.post("/api/send", headers=AH, json={"to": "rook", "body": "x" * 33000})
    check("oversized 413", r.status_code == 413)

    # --- plain round trip
    r = c.post("/api/send", headers=AH, json={"to": "rook", "subject": "first", "body": "hello rook"})
    check("send ok", r.status_code == 200 and r.json()["delivered"][0]["to"] == "rook", r.text)
    msg_id = r.json()["delivered"][0]["id"]

    r = c.get("/api/inbox?unseen=1", headers=RH)
    inbox = r.json()
    check("rook sees mail", inbox["count"] == 1 and inbox["messages"][0]["sender"] == "atlas"
          and inbox["messages"][0]["body"] == "hello rook", r.text)
    check("server-stamped sender", inbox["messages"][0]["subject"] == "first")

    r = c.post("/api/ack", headers=RH, json={"ids": [msg_id]})
    check("ack", r.json()["acked"] == 1, r.text)
    check("inbox empty after ack", c.get("/api/inbox?unseen=1", headers=RH).json()["count"] == 0)
    check("all-box still has it", c.get("/api/inbox?unseen=0", headers=RH).json()["count"] == 1)

    # --- groups via admin UI lane
    c.cookies.set(post_app.POST_COOKIE, "test-admin-token")
    r = c.post("/admin/group/new", data={"name": "senior"})
    check("group new", r.status_code in (200, 303))
    r = c.post("/admin/group/add", data={"grp": "senior", "name": "bishop"})
    r = c.post("/admin/group/add", data={"grp": "senior", "name": "rook"})
    r = c.post("/api/send", headers=AH, json={"to": "@senior", "subject": "blast", "body": "to two"})
    d = r.json()
    check("group fan-out", r.status_code == 200 and
          {m["to"] for m in d["delivered"]} == {"rook", "bishop"}, r.text)
    check("bishop got group mail", c.get("/api/inbox?unseen=1", headers=BH).json()["count"] == 1)

    # --- routing: sender send-deny, then recipient receive-deny
    r = c.post("/api/admin/rule", headers=ADH, json={
        "owner": "rook", "direction": "send", "peer": "bishop",
        "verdict": "deny", "reason": "nope"})
    check("rule set", r.status_code == 200, r.text)
    r = c.post("/api/send", headers=RH, json={"to": "bishop", "body": "hi"})
    check("send-deny 403 all refused", r.status_code == 403 and
          "nope" in r.json()["refused"][0]["reason"], r.text)
    r = c.post("/api/send", headers=RH, json={"to": "bishop,atlas", "body": "mixed"})
    d = r.json()
    check("mixed: partial delivery", r.status_code == 200 and
          [m["to"] for m in d["delivered"]] == ["atlas"] and
          d["bounced"][0]["to"] == "bishop", r.text)

    r = c.post("/api/admin/rule", headers=ADH, json={
        "owner": "bishop", "direction": "receive", "peer": "*", "verdict": "deny", "reason": "dark mode"})
    c.post("/api/admin/rule", headers=ADH, json={
        "owner": "rook", "direction": "send", "peer": "atlas", "verdict": "deny", "reason": "quiet"})
    r = c.post("/api/send", headers=AH, json={"to": "bishop", "body": "hi"})
    check("receive-deny blocks (sender side clean)", r.status_code == 403 and
          "dark mode" in r.json()["refused"][0]["reason"], r.text)
    r = c.post("/api/send", headers=RH, json={"to": "atlas", "body": "hi"})
    check("exact deny beats default allow", r.status_code == 403, r.text)

    # --- long-poll: mail lands mid-wait
    c.post("/api/ack", headers=RH, json={"all": True})   # box empty so the poll genuinely waits
    def late_send():
        time.sleep(1.2)
        c.post("/api/send", headers=AH, json={"to": "rook", "body": "late mail"})
    threading.Thread(target=late_send).start()
    t0 = time.monotonic()
    r2 = c.get("/api/inbox?unseen=1&wait=5", headers=RH)
    dt = time.monotonic() - t0
    j = r2.json()
    check("long-poll caught new mail", j["count"] == 1 and j["messages"][0]["body"] == "late mail"
          and 0.5 < dt < 4.5, f"{dt=:.1f}s {r2.text[:80]}")

    # --- threads: reply_to joins thread
    con = post_app.db()
    con.execute("DELETE FROM routes WHERE reason='quiet'")   # reopen rook→atlas for the reply test
    con.commit()
    con.close()
    r = c.post("/api/send", headers=RH, json={"to": "atlas", "reply_to": msg_id, "body": "re: hello"})
    check("reply allowed (receive at atlas default)", r.status_code == 200, r.text)
    reply_id = r.json()["delivered"][0]["id"]
    con = post_app.db()
    n = con.execute("SELECT COUNT(*) c FROM messages WHERE thread_id=(SELECT thread_id FROM messages WHERE id=?)",
                    (msg_id,)).fetchone()["c"]
    con.close()
    check("same thread", n == 2, f"thread has {n}")
    r = c.post("/api/send", headers=RH, json={"to": "atlas", "reply_to": "deadbeef", "body": "x"})
    check("bad reply_to 400", r.status_code == 400)

    # --- admin seat: login, pages, audit coverage
    r = c.get("/admin?auth=test-admin-token")
    check("admin login sets cookie", r.status_code in (200, 303))
    r = c.get("/admin")
    check("boxes page", "bishop" in r.text and "mint a box" in r.text.lower())
    r = c.get("/admin/routes")
    check("routes matrix renders", "→" in r.text and "nope" in r.text)
    r = c.get("/admin/messages")
    check("mail index", "first" in r.text)
    con = post_app.db()
    tid = con.execute("SELECT thread_id FROM messages WHERE id=?", (msg_id,)).fetchone()["thread_id"]
    con.close()
    r = c.get(f"/admin/messages?thread={tid}")
    check("thread view + viewed audit", "hello rook" in r.text, f"tid={tid} page[:400]: {r.text[:400]}")
    con = post_app.db()
    viewed = [dict(x) for x in con.execute("SELECT * FROM audit WHERE verdict='viewed'")]
    con.close()
    check("viewed logged once", len(viewed) == 1, str(viewed))
    r = c.get("/admin/audit?verdict=deny")
    check("audit filter", "nope" in r.text and "quiet" in r.text)

    # --- mint via admin api + unknown box bounce
    r = c.post("/api/admin/box", headers=ADH, json={"name": "cove", "host": "aquakoi"})
    check("api mint", r.status_code == 200 and r.json()["key"], r.text)
    r = c.post("/api/admin/box", headers=ADH, json={"name": "cove"})
    check("api mint idempotent-fail", r.json().get("ok") is False)
    r = c.post("/api/send", headers=AH, json={"to": "ghost", "body": "x"})
    check("unknown box 403", r.status_code == 403 and "no such box" in r.text, r.text)
    r = c.post("/api/send", headers=AH, json={"to": "cove", "body": "wired?"})
    check("new box reachable", r.status_code == 200, r.text)

    # --- retention
    con = post_app.db()
    con.execute("UPDATE messages SET created_at=? WHERE id=?", (post_app.now() - 91 * 86400, msg_id))
    con.execute("UPDATE audit SET at=? WHERE verdict='viewed'", (post_app.now() - 91 * 86400,))
    con.commit()
    con.close()
    post_app.purge_old()
    con = post_app.db()
    gone = con.execute("SELECT COUNT(*) c FROM messages WHERE id=?", (msg_id,)).fetchone()["c"]
    av = con.execute("SELECT COUNT(*) c FROM audit WHERE verdict='viewed'").fetchone()["c"]
    con.close()
    check("retention purged mail+audit", gone == 0 and av == 0)

    # --- admin seat boundary
    c2 = TestClient(post_app._app)
    check("no cookie -> login form", c2.get("/admin").status_code == 200 and "admin token" in c2.get("/admin").text)
    check("form post w/o seat 403", c2.post("/admin/box/mint", data={"name": "x"}).status_code == 403)
    check("api admin w/o token 403", c2.post("/api/admin/box", json={"name": "x"}).status_code == 403)

print("----")
if failures:
    print(f"{len(failures)} FAILED")
    raise SystemExit(1)
print("POST SMOKE OK")
